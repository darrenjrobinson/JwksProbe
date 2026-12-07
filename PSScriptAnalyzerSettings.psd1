@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Private factory helpers (New-VerifyResult) and test fixtures create in-memory objects only.
        'PSUseShouldProcessForStateChangingFunctions'
    )
}
