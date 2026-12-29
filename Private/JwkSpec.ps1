# Registered JWK parameters (IANA "JSON Web Key Parameters" registry, RFC 7517/7518/8037/9964
# and RFC 7517 section 4). Anything else on a JWK is an extension member.
$script:RegisteredJwkMembers = @(
    'kty', 'use', 'key_ops', 'alg', 'kid', 'x5u', 'x5c', 'x5t', 'x5t#S256',
    'crv', 'x', 'y', 'd',                    # EC / OKP
    'n', 'e', 'p', 'q', 'dp', 'dq', 'qi', 'oth', # RSA
    'k',                                     # oct
    'pub', 'priv',                           # AKP (RFC 9964)
    'ext', 'iat', 'nbf', 'exp', 'revoked'    # registered by other specs
)

$script:PrivateJwkMembers = @('d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv')

$script:KnownKty = @('RSA', 'EC', 'OKP', 'oct', 'AKP')

# OpenID provider metadata member that locates a second key set for new algorithms (OSKAN draft 00,
# section 3.1). The draft calls the name a placeholder, so it is defined once here.
$script:SecondKeySetMember = 'keys_uri'

# Media type a client names in Accept to say it can handle keys it does not understand
# (draft-campbell-accept-jwks-00 section 3). A provider may leave post-quantum keys out of the
# response when it is absent. FullSetAccept is the header value the draft suggests.
$script:FullSetMediaType = 'application/jwks+json'
$script:FullSetAccept = "$script:FullSetMediaType, application/jwk-set+json;q=0.9, application/json;q=0.8"

$script:RequiredJwkMembers = @{
    RSA = @('n', 'e')
    EC  = @('crv', 'x', 'y')
    OKP = @('crv', 'x')
    oct = @('k')
    AKP = @('alg', 'pub')
}

# Traditional JWS algorithms the module's reference verifier implements.
$script:JwsAlgorithms = @{
    RS256 = @{ Kty = 'RSA'; Hash = 'SHA256'; Padding = 'Pkcs1' }
    RS384 = @{ Kty = 'RSA'; Hash = 'SHA384'; Padding = 'Pkcs1' }
    RS512 = @{ Kty = 'RSA'; Hash = 'SHA512'; Padding = 'Pkcs1' }
    PS256 = @{ Kty = 'RSA'; Hash = 'SHA256'; Padding = 'Pss' }
    PS384 = @{ Kty = 'RSA'; Hash = 'SHA384'; Padding = 'Pss' }
    PS512 = @{ Kty = 'RSA'; Hash = 'SHA512'; Padding = 'Pss' }
    ES256 = @{ Kty = 'EC'; Hash = 'SHA256'; Crv = 'P-256'; CoordLen = 32 }
    ES384 = @{ Kty = 'EC'; Hash = 'SHA384'; Crv = 'P-384'; CoordLen = 48 }
    ES512 = @{ Kty = 'EC'; Hash = 'SHA512'; Crv = 'P-521'; CoordLen = 66 }
}

# Algorithm values a JWK may declare, by key type, for consistency checks.
# HPKE-n / HPKE-n-KE (IANA JOSE algorithms registry, draft-ietf-jose-hpke-encrypt) are listed under the
# key type their KEM uses: P-256/P-384/P-521 are EC keys, X25519/X448 are OKP keys.
$script:AlgByKty = @{
    RSA = @('RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512', 'RSA1_5')
    EC  = @('ES256', 'ES384', 'ES512', 'ES256K', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
        'HPKE-0', 'HPKE-1', 'HPKE-2', 'HPKE-7', 'HPKE-0-KE', 'HPKE-1-KE', 'HPKE-2-KE', 'HPKE-7-KE')
    OKP = @('EdDSA', 'Ed25519', 'Ed448', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
        'HPKE-3', 'HPKE-4', 'HPKE-5', 'HPKE-6', 'HPKE-3-KE', 'HPKE-5-KE')
    oct = @('HS256', 'HS384', 'HS512', 'A128KW', 'A192KW', 'A256KW', 'dir', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW')
    # AKP: ML-DSA-44/65/87 are registered (RFC 9964). The composites are the five combinations in
    # draft-ietf-jose-pq-composite-sigs (ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 were dropped from it
    # in November 2026). An AKP alg outside this list is reported as Info, not as an error.
    AKP = @('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
        'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519')
}

# Length in bytes of an AKP "pub". ML-DSA: FIPS 204 table 2. Composites: the ML-DSA key followed by an
# uncompressed EC point (65 bytes for P-256, 97 for P-384) or a 32-byte Ed25519 key.
$script:AkpPubLen = @{
    'ML-DSA-44' = 1312; 'ML-DSA-65' = 1952; 'ML-DSA-87' = 2592
    'ML-DSA-44-ES256' = 1312 + 65; 'ML-DSA-65-ES256' = 1952 + 65; 'ML-DSA-65-ES384' = 1952 + 97; 'ML-DSA-87-ES384' = 2592 + 97
    'ML-DSA-44-Ed25519' = 1312 + 32
}
$script:RegisteredAkpAlg = @('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87')

$script:EcCurveForAlg = @{ ES256 = 'P-256'; ES384 = 'P-384'; ES512 = 'P-521'; ES256K = 'secp256k1' }
$script:EcCoordLen = @{ 'P-256' = 32; 'P-384' = 48; 'P-521' = 66; 'secp256k1' = 32 }

function Get-JwkThumbprint {
    <# RFC 7638 JWK thumbprint (SHA-256, base64url). Returns $null when the key type is unknown or members are missing. #>
    param([System.Text.Json.JsonElement]$Jwk)
    try {
        $kty = Get-JsonString $Jwk 'kty'
        $members = switch -CaseSensitive ($kty) {
            'RSA' { 'e', 'kty', 'n' }
            'EC' { 'crv', 'kty', 'x', 'y' }
            'OKP' { 'crv', 'kty', 'x' }
            'oct' { 'k', 'kty' }
            'AKP' { 'alg', 'kty', 'pub' }
            default { $null }
        }
        if ($null -eq $members) { return $null }
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($m in $members) {
            $v = Get-JsonString $Jwk $m
            if ($null -eq $v) { return $null }
            $parts.Add(('"{0}":{1}' -f $m, [System.Text.Json.JsonSerializer]::Serialize($v, [string])))
        }
        $canonical = '{' + ($parts -join ',') + '}'
        $hash = [System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonical))
        ConvertTo-Base64Url $hash
    }
    catch { $null }
}
