using System;
using System.Collections.Generic;
using System.Globalization;
using InnerConnect.Models;
using Microsoft.Data.Sqlite;

namespace InnerConnect.Data;

/// <summary>
/// SQLite 持久化层：主机、分组、凭据、连接/命令审计、设置键值。
///
/// 数据库文件位于**程序目录下的 data\innerconnect.db**，便于随程序整体拷贝与备份。
/// 有就用、没有就建——程序不在用户的个人目录里创建任何文件。
///
/// 所有写方法必须走 <see cref="OpenWriteConnection"/>：SQLite 同一时刻只允许一个写事务，
/// WAL 下的写写冲突不会被 busy_timeout 可靠排队，只能靠进程内读写锁串行化。

/// </summary>
/// <summary>
/// DatabaseService 分片 —— 核心：字段、构造、连接与写锁、通用读取辅助。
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

    public DatabaseService() : this(null)
    {
    }

    /// <summary>
    /// 指定数据库文件路径的构造。
    ///
    /// 只给测试用：默认构造会在**程序目录**下建库并触发旧库迁移，
    /// 测试若用它就会把用户真实的旧库拷进测试输出目录——既脏又不可预期。
    /// 显式给路径时不做迁移（调用方自己管这个库）。
    /// </summary>
    internal DatabaseService(string? explicitDatabasePath)
    {
        // 数据库放在数据根目录下的 data 子目录，便于随程序整体拷贝与备份。
        // 数据根目录通常是程序目录；装在 Program Files 下（普通用户写不了）
        // 时改放 %LOCALAPPDATA%\InnerConnect，详见 Core.AppPaths。
        string baseDir = Core.AppPaths.DataRoot;
        string folder = explicitDatabasePath is null
            ? Core.AppPaths.DataFolder
            : System.IO.Path.GetDirectoryName(explicitDatabasePath)!;
        System.IO.Directory.CreateDirectory(folder);

        _databasePath = explicitDatabasePath ?? System.IO.Path.Combine(folder, DatabaseFileName);

        // **数据只存在数据根目录下，不做旧库迁移、不碰用户目录。**
        //
        // 数据根目录下的 data\innerconnect.db：有就用，没有就建。
        // 旧版本曾把库放在 %LocalAppData%\InnerConnect，那份文件本程序不再读取、
        // 不再搬运、也不删除——它是用户目录里的东西，程序不该去动。
        // 想用旧数据的话，自己把文件复制到数据根目录的 data\ 下即可。

        // Default Timeout 让并发写入等待而不是立刻抛 “database is locked”。
        _connectionString = $"Data Source={_databasePath};Default Timeout=15";

        // 立刻把表结构补齐（建表 + 补列）。旧库里可能缺列，
        // 不先补好会让任何读取该表的代码直接报 "no such column"。
        EnsureSchemaReady();
    }

    /// <summary>数据库文件的完整路径（程序目录下的 data\innerconnect.db）。</summary>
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
