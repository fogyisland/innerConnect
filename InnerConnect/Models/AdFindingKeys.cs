namespace InnerConnect.Models;

/// <summary>
/// AD 体检发现项的稳定标识。
///
/// ## 为什么单独一个文件
///
/// <c>PolicyGapService</c> 要靠这些标识把发现项对上 CIS / 等保基线。
/// 原本它匹配的是标题里的中文字面量（<c>title.StartsWith("最小密码长度")</c>），
/// 而标题是**要随语言变化的显示文本**——两者绑在一起的结果是：
/// 一旦标题本地化，基线比对静默失效，表现为「10 条基线全部无法判定」
/// 或「全部判成符合」，程序不崩、界面正常，只是结论错了。
///
/// 约定：
/// - <c>AdFinding.Key</c> 存这里的常量，**永远不翻译**；
/// - <c>AdFinding.Title</c> / <c>Detail</c> / <c>Recommendation</c> 是显示文本，可以本地化；
/// - 匹配一律走 Key，不要再拿 Title 做判断。
///
/// 新增发现项时在这里补一个常量，并在 <c>AdAuditService</c> 里赋上。
/// </summary>
public static class AdFindingKeys
{
    // ---------- 域密码策略 ----------
    public const string CannotReadDomainObject = "CannotReadDomainObject";
    public const string CannotReadDomainPasswordPolicy = "CannotReadDomainPasswordPolicy";
    public const string CannotReadMinPasswordLength = "CannotReadMinPasswordLength";
    public const string MinPasswordLengthTooShort = "MinPasswordLengthTooShort";
    public const string CannotReadPasswordComplexity = "CannotReadPasswordComplexity";
    public const string PasswordComplexityDisabled = "PasswordComplexityDisabled";
    public const string ReversibleEncryptionEnabled = "ReversibleEncryptionEnabled";
    public const string CannotReadPasswordHistory = "CannotReadPasswordHistory";
    public const string PasswordHistoryTooShort = "PasswordHistoryTooShort";
    public const string MinPasswordAgeZero = "MinPasswordAgeZero";
    public const string CannotReadMaxPasswordAge = "CannotReadMaxPasswordAge";
    public const string DomainPasswordNeverExpires = "DomainPasswordNeverExpires";
    public const string MaxPasswordAgeTooShort = "MaxPasswordAgeTooShort";
    public const string FineGrainedPoliciesPresent = "FineGrainedPoliciesPresent";
    public const string CannotReadFineGrainedPolicies = "CannotReadFineGrainedPolicies";

    // ---------- 锁定策略 ----------
    public const string CannotReadLockoutThreshold = "CannotReadLockoutThreshold";
    public const string LockoutThresholdNotSet = "LockoutThresholdNotSet";
    public const string LockoutThresholdTooHigh = "LockoutThresholdTooHigh";
    public const string CannotReadLockoutObservationWindow = "CannotReadLockoutObservationWindow";
    public const string LockoutObservationWindowTooLong = "LockoutObservationWindowTooLong";
    public const string CannotReadLockoutDuration = "CannotReadLockoutDuration";
    public const string LockoutUntilAdminUnlock = "LockoutUntilAdminUnlock";
    public const string LockoutDurationValue = "LockoutDurationValue";

    // ---------- 账号 ----------
    public const string CannotEnumerateDomainUsers = "CannotEnumerateDomainUsers";
    public const string BuiltInGuestEnabled = "BuiltInGuestEnabled";
    public const string AccountsPasswordNeverExpires = "AccountsPasswordNeverExpires";
    public const string AccountsPasswordNotRequired = "AccountsPasswordNotRequired";
    public const string AccountsReversibleEncryption = "AccountsReversibleEncryption";
    public const string AccountsDesOnly = "AccountsDesOnly";
    public const string AccountsWithoutPreauth = "AccountsWithoutPreauth";
    public const string AccountsUnconstrainedDelegation = "AccountsUnconstrainedDelegation";
    public const string AccountsProtocolTransitionDelegation = "AccountsProtocolTransitionDelegation";
    public const string AccountsConstrainedDelegation = "AccountsConstrainedDelegation";
    public const string SpnKerberoastable = "SpnKerberoastable";
    public const string OrphanedAdminCount = "OrphanedAdminCount";
    public const string PrivilegedMembers = "PrivilegedMembers";
    public const string PrivilegedNotInProtectedUsers = "PrivilegedNotInProtectedUsers";
    public const string AccountsPasswordNeverSet = "AccountsPasswordNeverSet";
    public const string AccountsNeverLoggedOn = "AccountsNeverLoggedOn";
    public const string StaleAccounts = "StaleAccounts";
    public const string AccountsWithUnknownPasswordOrLogon = "AccountsWithUnknownPasswordOrLogon";
    public const string KrbtgtPasswordNotRotated = "KrbtgtPasswordNotRotated";

    // ---------- 计算机与委派 ----------
    public const string ComputersUnconstrainedDelegation = "ComputersUnconstrainedDelegation";
    public const string ComputersProtocolTransitionDelegation = "ComputersProtocolTransitionDelegation";
    public const string ComputersResourceBasedConstrainedDelegation = "ComputersResourceBasedConstrainedDelegation";

    // ---------- 域基础设施 ----------
    public const string CannotCountGroups = "CannotCountGroups";
    public const string CannotCountComputers = "CannotCountComputers";
    public const string DomainFunctionalLevelOld = "DomainFunctionalLevelOld";
    public const string ForestFunctionalLevelOld = "ForestFunctionalLevelOld";
    public const string MachineAccountQuotaHigh = "MachineAccountQuotaHigh";
    public const string DomainControllersEndOfLife = "DomainControllersEndOfLife";
    public const string TrustWithoutSidFiltering = "TrustWithoutSidFiltering";
    public const string TrustsPresent = "TrustsPresent";
    public const string RecycleBinDisabled = "RecycleBinDisabled";
    public const string AdcsEsc1Templates = "AdcsEsc1Templates";

    // ---------- 读取失败（基础设施） ----------
    // 注意：这里只登记**确实会产生发现项**的读取失败。
    // 域/林功能级别取自 RootDSE（无查询、无失败路径），回收站读取失败按设计静默跳过，
    // 两者都不产生发现项，因此没有对应常量。
    public const string CannotReadMachineAccountQuota = "CannotReadMachineAccountQuota";
    public const string CannotReadDomainControllers = "CannotReadDomainControllers";
    public const string CannotReadTrusts = "CannotReadTrusts";
    public const string CannotReadCertificateTemplates = "CannotReadCertificateTemplates";
}
