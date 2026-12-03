using System;
using System.Collections.Generic;
using System.Globalization;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// SQLite 持久化层：主机、分组、凭据、连接/命令审计、设置键值。
///
/// 数据库文件位于程序目录下的 data\innerconnect.db，便于随程序整体拷贝与备份；
/// 旧版本曾放在 %LocalAppData%\InnerConnect，首次启动会自动迁移（见 TryMigrateFromLegacyLocation）。
///
/// 所有写方法必须走 <see cref="OpenWriteConnection"/>：SQLite 同一时刻只允许一个写事务，
/// WAL 下的写写冲突不会被 busy_timeout 可靠排队，只能靠进程内读写锁串行化。

/// </summary>
/// <summary>
/// DatabaseService 分片 —— 核心：字段、构造、旧库迁移、连接与写锁、通用读取辅助。
/// </summary>
public sealed partial class DatabaseService
{
    private readonly string _databasePath;

    private readonly string _connectionString;

    /// <summary>
    /// 写操作串行化锁。
    ///
    /// SQLite 同一时刻只允许一个写事务，且 WAL 下的写写冲突表现为 "database is locked"，
    /// 并不会被 busy_timeout 可靠地排队（实测仍会抛错）。
    /// 本程序有多个 ViewModel 会并发写（扫描落库、审计日志、设置保存），
    /// 因此这里用进程内的读写锁把写操作排成队：写与写互斥，读不受影响。
    /// </summary>
    private readonly ReaderWriterLockSlim _writeLock = new(LockRecursionPolicy.SupportsRecursion);

    /// <summary>数据库文件名。</summary>
    private const string DatabaseFileName = "innerconnect.db";

    public DatabaseService()
    {
        // 数据库放在程序目录下的 data 子目录，便于随程序整体拷贝与备份。
        string baseDir = AppDomain.CurrentDomain.BaseDirectory;
        string folder = System.IO.Path.Combine(baseDir, "data");
        System.IO.Directory.CreateDirectory(folder);

        _databasePath = System.IO.Path.Combine(folder, DatabaseFileName);

        // 一次性迁移：旧版本把数据库放在 %LocalAppData%\InnerConnect，
        // 若新位置还没有数据库而旧位置有，则先拷贝过来，避免用户数据丢失。
        TryMigrateFromLegacyLocation(folder);

        // Default Timeout 让并发写入等待而不是立刻抛 “database is locked”。
        _connectionString = $"Data Source={_databasePath};Default Timeout=15";

        // 立刻把表结构补齐（建表 + 补列）。旧库里可能缺列，
        // 不先补好会让任何读取该表的代码直接报 "no such column"。
        EnsureSchemaReady();
    }

    private static void TryMigrateFromLegacyLocation(string newFolder)
    {
        try
        {
            string newPath = System.IO.Path.Combine(newFolder, DatabaseFileName);
            if (System.IO.File.Exists(newPath))
            {
                return;
            }

            string legacyFolder = System.IO.Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "InnerConnect");
            string legacyPath = System.IO.Path.Combine(legacyFolder, DatabaseFileName);
            if (!System.IO.File.Exists(legacyPath))
            {
                return;
            }

            // 先迁移 WAL 附属文件：旧库若是 WAL 模式，主体文件里可能缺少尚未 checkpoint 的数据，
            // 只拷 .db 会丢掉最近的写入。顺序上必须让 -wal 先于主体就位。
            CopyIfExists(legacyPath + "-wal", newPath + "-wal");
            CopyIfExists(legacyPath + "-shm", newPath + "-shm");
            System.IO.File.Copy(legacyPath, newPath, overwrite: true);

            // 主体就位后再补拷一次 -wal：迁移期间旧进程可能又写入了数据。
            // 覆盖式拷贝，保证 -wal 与主体文件属于同一时刻。
            CopyIfExists(legacyPath + "-wal", newPath + "-wal", overwrite: true);
            CopyIfExists(legacyPath + "-shm", newPath + "-shm", overwrite: true);

            System.Diagnostics.Debug.WriteLine($"已从旧位置迁移数据库：{legacyPath} → {newPath}");
        }
        catch (Exception exception) when (exception is System.IO.IOException or UnauthorizedAccessException)
        {
            // 迁移失败不阻断启动，后续会以新位置的空库运行。
            System.Diagnostics.Debug.WriteLine("迁移旧数据库失败：" + exception.Message);
        }
    }

    private static void CopyIfExists(string source, string destination, bool overwrite = false)
    {
        if (System.IO.File.Exists(source))
        {
            System.IO.File.Copy(source, destination, overwrite);
        }
    }

    public string DatabasePath => _databasePath;

    private SqliteConnection OpenConnection()
    {
        SqliteConnection connection = new(_connectionString);
        connection.Open();

        // busy_timeout 作为第二道防线：即使进程内锁漏掉某个写入口，
        // SQLite 自己也会先等一会儿而不是立刻报错。
        using (SqliteCommand pragma = connection.CreateCommand())
        {
            pragma.CommandText = "PRAGMA busy_timeout=5000;";
            pragma.ExecuteNonQuery();
        }

        return connection;
    }

    /// <summary>
    /// 打开一个“持有写锁”的连接。释放连接时自动释放写锁。
    /// SQLite 同一时刻只允许一个写事务，进程内必须自己排队，
    /// 否则并发写会抛 "database is locked"。
    /// </summary>
    private LockedConnection OpenWriteConnection()
    {
        _writeLock.EnterWriteLock();
        try
        {
            return new LockedConnection(OpenConnection(), _writeLock);
        }
        catch
        {
            _writeLock.ExitWriteLock();
            throw;
        }
    }

    /// <summary>写连接包装：Dispose 时先关连接再释放写锁，保证顺序正确。</summary>
    private sealed class LockedConnection : IDisposable
    {
        private readonly ReaderWriterLockSlim _writeLock;
        private bool _disposed;

        public LockedConnection(SqliteConnection connection, ReaderWriterLockSlim writeLock)
        {
            Connection = connection;
            _writeLock = writeLock;
        }

        public SqliteConnection Connection { get; }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            Connection.Dispose();
            _writeLock.ExitWriteLock();
        }
    }

    private static string GetString(SqliteDataReader reader, string column)
    {
        int index = reader.GetOrdinal(column);
        return reader.IsDBNull(index) ? string.Empty : reader.GetString(index);
    }

    /// <summary>
    /// 读取整型列，列不存在或为 NULL 时返回 0。
    /// 兼容旧版本数据库：新增列在迁移完成前可能缺失，不能让读取直接抛异常。
    /// </summary>
    private static int GetInt(SqliteDataReader reader, string column)
    {
        int index;
        try
        {
            index = reader.GetOrdinal(column);
        }
        catch (IndexOutOfRangeException)
        {
            return 0;
        }

        return reader.IsDBNull(index) ? 0 : reader.GetInt32(index);
    }

    /// <summary>读取可空整型列（如 ParentId），列缺失或为 NULL 时返回 null。</summary>
    private static int? ReadNullableInt(SqliteDataReader reader, string column)
    {
        int index;
        try
        {
            index = reader.GetOrdinal(column);
        }
        catch (IndexOutOfRangeException)
        {
            return null;
        }

        return reader.IsDBNull(index) ? null : reader.GetInt32(index);
    }

    private static DateTime? ReadDate(SqliteDataReader reader, string column)
    {
        int index = reader.GetOrdinal(column);
        if (reader.IsDBNull(index))
        {
            return null;
        }

        return DateTime.TryParse(reader.GetString(index), CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out DateTime value) ? value : null;
    }

}
