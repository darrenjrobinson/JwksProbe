function ConvertFrom-Base64Url {
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    if ($Value -notmatch '^[A-Za-z0-9_-]*$') {
        throw "Value is not base64url (RFC 4648 section 5) encoded."
    }
    $s = $Value.Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) {
        2 { $s += '==' }
        3 { $s += '=' }
        1 { throw "Invalid base64url length." }
    }
    , [Convert]::FromBase64String($s)
}

function ConvertTo-Base64Url {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-JwksJson {
    <#
        Parses JSON into a JsonElement tree. System.Text.Json keeps member order,
        preserves duplicate detection and does not coerce types, which matters when
        we inspect what a publisher actually sent.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Json)
    $opts = [System.Text.Json.JsonDocumentOptions]::new()
    $opts.AllowTrailingCommas = $false
    $opts.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
    [System.Text.Json.JsonDocument]::Parse($Json, $opts).RootElement
}

function Get-JsonString {
    # Returns the string value of a member, $null when absent, or throws when the member has another type.
    param([System.Text.Json.JsonElement]$Element, [string]$Name)
    $v = [System.Text.Json.JsonElement]::new()
    if (-not $Element.TryGetProperty($Name, [ref]$v)) { return $null }
    if ($v.ValueKind -ne [System.Text.Json.JsonValueKind]::String) {
        throw "Member '$Name' is $($v.ValueKind), expected String."
    }
    $v.GetString()
}

function Test-JsonMember {
    param([System.Text.Json.JsonElement]$Element, [string]$Name)
    $v = [System.Text.Json.JsonElement]::new()
    $Element.TryGetProperty($Name, [ref]$v)
}

function Get-JsonMember {
    param([System.Text.Json.JsonElement]$Element, [string]$Name)
    $v = [System.Text.Json.JsonElement]::new()
    if ($Element.TryGetProperty($Name, [ref]$v)) { return $v }
    $null
}

function ConvertTo-PlainObject {
    # JsonElement -> PowerShell ordered hashtable / array / scalar, for display.
    param([System.Text.Json.JsonElement]$Element)
    switch ($Element.ValueKind) {
        'Object' {
            $h = [ordered]@{}
            foreach ($p in $Element.EnumerateObject()) { $h[$p.Name] = ConvertTo-PlainObject $p.Value }
            return $h
        }
        'Array' { return , @($Element.EnumerateArray() | ForEach-Object { ConvertTo-PlainObject $_ }) }
        'String' { return $Element.GetString() }
        'Number' {
            # JSON numbers have no range limit. One that fits neither type is shown as written.
            $d = [decimal]0
            if ($Element.TryGetDecimal([ref]$d)) { return $d }
            $f = [double]0
            if ($Element.TryGetDouble([ref]$f) -and [double]::IsFinite($f)) { return $f }
            return $Element.GetRawText()
        }
        'True' { return $true }
        'False' { return $false }
        default { return $null }
    }
}

function ConvertTo-X509Certificate {
    # X509CertificateLoader exists from .NET 9; the byte[] constructor is obsolete there but needed on PowerShell 7.2-7.4.
    param([byte[]]$Der)
    $loader = 'System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]
    if ($loader) { return $loader::LoadCertificate($Der) }
    [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Der)
}
