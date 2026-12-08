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
        // 数据库放在程序目录下的 data 子目录，便于随程序整体拷贝与备份。
        string baseDir = AppDomain.CurrentDomain.BaseDirectory;
        string folder = explicitDatabasePath is null
            ? System.IO.Path.Combine(baseDir, "data")
            : System.IO.Path.GetDirectoryName(explicitDatabasePath)!;
        System.IO.Directory.CreateDirectory(folder);

        _databasePath = explicitDatabasePath ?? System.IO.Path.Combine(folder, DatabaseFileName);

        // **这里不做旧库迁移。**
        //
        // 旧版本把库放在 %LocalAppData%\InnerConnect，升级时要不要把旧数据搬过来，
        // 必须由用户决定（见 App.OfferLegacyDataImport）——搬与不搬是两种完全不同
        // 的结果：新装的程序理应是空的。
        //
        // 早先这里是无条件迁移，于是「先弹窗问、用户点了否、构造函数照样搬」，
        // 询问框形同虚设：库里照样凭空多出几年前的资产。
        // 现在只有用户明确同意时，App 才会调用 MigrateFromLegacyLocation。

        // Default Timeout 让并发写入等待而不是立刻抛 “database is locked”。
        _connectionString = $"Data Source={_databasePath};Default Timeout=15";

        // 立刻把表结构补齐（建表 + 补列）。旧库里可能缺列，
        // 不先补好会让任何读取该表的代码直接报 "no such column"。
        EnsureSchemaReady();
    }

    /// <summary>
    /// 旧版本数据库的位置（%LocalAppData%\InnerConnect）。
    ///
    /// 旧版本把库放在那里，新版本改放程序目录。**新位置没有库、旧位置有**时，
    /// 说明这是一次「从旧版升级」——要不要把旧数据搬过来，交给用户决定
    /// （见 <see cref="TryFindLegacyDatabase"/>）。
    /// </summary>
    public static string LegacyFolder => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "InnerConnect");

    /// <summary>
    /// 检查是否存在旧版本的数据库（纯文件检查，不需要打开数据库）。
    ///
    /// 存在的含义：用户可能从旧版升级而来。**本方法不做任何拷贝**——
    /// 搬不搬由用户决定，否则新装的程序会莫名其妙多出几年前的资产。
    ///
    /// <paramref name="legacyFolder"/> 为空时用默认的旧位置；
    /// 传参是为了让测试能指向临时目录，不去动用户真实的旧库。
    /// </summary>
    public static bool TryFindLegacyDatabase(out string legacyPath, string? legacyFolder = null)
    {
        string root = legacyFolder ?? LegacyFolder;
        legacyPath = System.IO.Path.Combine(root, DatabaseFileName);
        return System.IO.File.Exists(legacyPath);
    }

    /// <summary>
    /// 把旧版本放在 <c>%LocalAppData%\InnerConnect</c> 的数据库迁移到新位置。
    ///
    /// <paramref name="legacyFolder"/> 为空时用默认的旧位置；
    /// 传参是为了让测试能指向临时目录，不去动用户真实的旧库。
    ///
    /// **迁移数据，但不迁移程序锁**——见 <see cref="SkipMigratedAppLock"/> 的说明。
    /// </summary>
    internal static void MigrateFromLegacyLocation(string newFolder, string? legacyFolder = null)
    {
        try
        {
            string newPath = System.IO.Path.Combine(newFolder, DatabaseFileName);
            if (System.IO.File.Exists(newPath))
            {
                return;
            }

            // 目标目录可能还不存在（默认流程里由构造器建好，
            // 但迁移方法自己保证更稳妥——否则拷贝会抛 DirectoryNotFoundException）。
            System.IO.Directory.CreateDirectory(newFolder);

            string legacyRoot = legacyFolder ?? System.IO.Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "InnerConnect");
            string legacyPath = System.IO.Path.Combine(legacyRoot, DatabaseFileName);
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

            // **程序锁不随数据迁移。**
            //
            // 锁是**本机界面门禁**，不是数据保护：它挡的只是「别人顺手打开这个程序」，
            // 而数据库文件本来就是明文（README 的安全边界里写明了）。
            //
            // 但旧库里存着一个用户可能已经忘记的密码哈希——把它继承到新副本，
            // 等于让人被挡在自己的资产库外面：删掉新库重来又会再次迁移、再被锁上，
            // 成了死循环（新装的用户根本不知道发生过迁移）。
            //
            // 所以这里只迁移数据，锁在新副本里重新设置（设置页一键即可）。
            SkipMigratedAppLock(newPath);

            System.Diagnostics.Debug.WriteLine($"已从旧位置迁移数据库：{legacyPath} → {newPath}");
        }
        catch (Exception exception) when (exception is System.IO.IOException or UnauthorizedAccessException)
        {
            // 迁移失败不阻断启动，后续会以新位置的空库运行。
            System.Diagnostics.Debug.WriteLine("迁移旧数据库失败：" + exception.Message);
        }
    }

    /// <summary>
    /// 清除随旧库迁移过来的程序锁，并留下标记供设置页提示。
    ///
    /// 旧库太老、还没有 AppSettings 表时直接跳过——那时本来也没有锁。
    /// </summary>
    private static void SkipMigratedAppLock(string newPath)
    {
        try
        {
            using Microsoft.Data.Sqlite.SqliteConnection connection =
                new($"Data Source={newPath};Default Timeout=15");
            connection.Open();

            using Microsoft.Data.Sqlite.SqliteCommand command = connection.CreateCommand();

            // 先确认表在不在（很老的库里没有这张表）。
            command.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='AppSettings';";
            long tableCount = Convert.ToInt64(command.ExecuteScalar());
            if (tableCount == 0)
            {
                return;
            }

            command.CommandText = "SELECT COUNT(*) FROM AppSettings WHERE Key = 'AppLock';";
            long lockCount = Convert.ToInt64(command.ExecuteScalar());
            if (lockCount == 0)
            {
                return;
            }

            command.CommandText = """
                DELETE FROM AppSettings WHERE Key = 'AppLock';
                INSERT OR REPLACE INTO AppSettings (Key, Value)
                VALUES ('AppLock.SkippedByMigration', '1');
                """;
            command.ExecuteNonQuery();

            System.Diagnostics.Debug.WriteLine("旧库的程序锁未随数据迁移，需在新位置重新设置。");
        }
        catch (Exception exception) when (exception is System.IO.IOException or UnauthorizedAccessException
                                         or Microsoft.Data.Sqlite.SqliteException)
        {
            // 清不掉锁不该阻断启动：最坏情况是用户仍需输入旧密码。
            System.Diagnostics.Debug.WriteLine("清除迁移的程序锁失败：" + exception.Message);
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
