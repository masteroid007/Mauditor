from __future__ import annotations

from .base import (
    BaseRule,
    _call_name,
    _has_keyword_argument,
    _is_string_literal,
    _keyword_arguments,
    _make_finding,
    _hardcoded_findings,
    _resolved_call_name,
    _literal_string,
    _literal_false,
    _call_keywords,
    _is_requests_call,
    _requests_url_argument,
    _is_user_controlled,
    _is_dynamic_expression,
)

from .code_injection import (
    EvalRule,
    ExecRule,
    CompileRule,
    OsSystemRule,
    CommandInjectionRule,
    SubprocessShellRule,
    DynamicImportRule,
    UnsafeEvalInputRule,
    UnsafeExecInputRule,
    DynamicCodeCompilationRule,
    UnsafeCompileExecutionRule,
    DynamicGetattrExecutionRule,
    UnsafeImportUsageRule,
    DynamicModuleLoadingRule,
    UnsafeTemplateEvaluationRule,
    DynamicallyGeneratedCodeRule,
    UnsafeExpressionEvaluationRule,
)

from .sql_injection import (
    SqlInjectionRule,
    SqlConcatRule,
    SqlFStringRule,
    SqlFormatMethodRule,
    SqlPercentFormatRule,
    DynamicTableColumnRule,
    UnsafeSQLAlchemyTextRule,
    UnsafeMongoQueryRule,
    NoSqlOperatorInjectionRule,
    UnsafeDbQueryUntrustedInputRule,
    SqlUnsafeWrapperRule,
)

from .hardcoded_secrets import (
    HardcodedPasswordRule,
    HardcodedSecretRule,
    HardcodedTokenRule,
    HardcodedApiKeyRule,
    HardcodedSecretKeyRule,
    HardcodedAccessTokenRule,
    HardcodedRefreshTokenRule,
    HardcodedClientSecretRule,
    HardcodedPrivateKeyRule,
    HardcodedDatabaseCredentialsRule,
    HardcodedConnectionStringRule,
    HardcodedAwsKeyRule,
    HardcodedGoogleApiKeyRule,
    HardcodedGithubTokenRule,
    HardcodedJwtSecretRule,
    HardcodedSmtpCredentialsRule,
    HardcodedRedisCredentialsRule,
    HardcodedCloudStorageCredentialsRule,
    HardcodedEncryptionPasswordRule,
)

from .crypto import (
    WeakHashAlgorithmRule,
    InsecureRandomRule,
    WeakPasswordHashRule,
    Md5UsageRule,
    Sha1UsageRule,
    WeakCryptoAlgorithmRule,
    EcbModeRule,
    InsecurePaddingRule,
    StaticIvRule,
    HardcodedCryptoKeyRule,
    RandomTokenGenerationRule,
    WeakPasswordHashConfigRule,
    InsecureKeySizeRule,
)

from .network import (
    InsecureTLSRule,
    InsecureHTTPRule,
    SSRFRule,
    HttpWithoutTlsRule,
    DisabledCertVerificationRule,
    DisabledHostnameVerificationRule,
    InsecureSslContextRule,
    DeprecatedTlsVersionRule,
    InsecureFtpRule,
    TelnetUsageRule,
    UnsafeSocketConfigRule,
    HardcodedNetworkCredentialsRule,
    InsecureNetworkProtocolRule,
)

from .filesystem import (
    PathTraversalRule,
    InsecureTempFileRule,
    UserControlledPathTraversalRule,
    UnsafeFilePermissionsRule,
    InsecureTempFileCreationRule,
    UnsafeZipExtractRule,
    UnsafeTarExtractRule,
    SymlinkRiskRule,
    UnsafeFileDeletionRule,
    InsecureFileOpeningRule,
)

from .deserialization import (
    PickleRule,
    UnsafeYamlLoadRule,
    UnsafePickleLoadsRule,
    UnsafePickleLoadRule,
    UnsafeYamlDeserializationRule,
    UnsafeObjectDeserializationRule,
    UnsafeJsonObjectConversionRule,
    InsecureSensitiveDataSerializationRule,
)

from .auth import (
    OrdinaryPasswordComparisonRule,
    MissingPasswordHashingRule,
    WeakPasswordHashParamsRule,
    HardcodedAuthCredentialsRule,
    MissingAuthCheckRule,
    InsecureSessionConfigRule,
    MissingSessionExpirationRule,
    InsecureJwtVerificationRule,
    DisabledJwtSignatureVerificationRule,
    WeakAuthTokenGenRule,
)

from .web import (
    XssHtmlGenerationRule,
    UnsafeHtmlRenderingRule,
    UnsafeRedirectDestinationRule,
    OpenRedirectRule,
    MissingCsrfProtectionRule,
    InsecureCookieConfigRule,
    MissingSecureCookieAttributesRule,
    MissingSecurityHeadersRule,
    UnsafeCorsConfigRule,
    SsrfPatternRule,
)

from .dangerous_functions import (
    OsSystemUsageRule,
    UnsafeSubprocessPopenRule,
    UnsafeSubprocessRunRule,
    ShellTrueUsageRule,
    OsPopenRule,
    UnsafeProcessExecutionUserInputRule,
    DangerousCtypesUsageRule,
    UnsafeDynamicCodeWrapperRule,
)

from .config import (
    DebugModeEnabledRule,
    InsecureHostBindingRule,
    DisabledSecurityChecksRule,
    InsecureDefaultConfigRule,
    ExposedSensitiveConfigRule,
)

from .logging_errors import (
    LogSecretsRule,
    LogAuthTokensRule,
    ExposeExceptionDetailsRule,
    UnsafeErrorPathRule,
    LogPiiRule,
)

from .resource_management import (
    MissingHttpTimeoutRule,
    MissingSocketTimeoutRule,
    UnboundedResourceConsumptionRule,
    UnsafeRecursiveProcessingRule,
    MissingArchiveResourceLimitsRule,
)

from .python_specific import (
    UnsafeBuiltinsUsageRule,
    SysPathManipulationRule,
    SysModulesManipulationRule,
    DangerousInspectUsageRule,
    UnsafeRunpyUsageRule,
)
