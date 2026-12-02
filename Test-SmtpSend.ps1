<#
.SYNOPSIS
    SMTP send diagnostic - implicit TLS (port 465) or STARTTLS (port 587), with authentication.
.DESCRIPTION
    Uses raw TcpClient + SslStream. Send-MailMessage / System.Net.Mail.SmtpClient are not used:
    they are obsolete and cannot do implicit TLS on port 465.
    Logs each stage: DNS, TCP, TLS (protocol, cipher, certificate), full SMTP dialog (credentials masked),
    AUTH, MAIL/RCPT/DATA. On failure reports the failed stage plus a likely cause.
.EXAMPLE
    .\Test-SmtpSend.ps1 -SmtpServer smtp.example.com -Port 465 -From test@example.com -To admin@example.com
.EXAMPLE
    $cred = Get-Credential
    .\Test-SmtpSend.ps1 -SmtpServer smtp.example.com -Port 587 -From test@example.com -To admin@example.com -Credential $cred -LogPath .\smtp-test.log
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SmtpServer,
    [ValidateSet(465, 587)][int]$Port = 587,
    [Parameter(Mandatory)][string]$From,
    [Parameter(Mandatory)][string[]]$To,
    [pscredential]$Credential,
    [string]$Subject = 'SMTP Server test',
    [ValidateSet('Auto', 'PLAIN', 'LOGIN')][string]$AuthMethod = 'Auto',
    [ValidateSet('Tls12', 'Tls13', 'SystemDefault')][string]$TlsProtocol = 'Tls12',
    [ValidateRange(1, 300)][int]$TimeoutSec = 15,
    [string]$HeloName,
    [switch]$SkipCertificateCheck,
    [string]$LogPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

#region Helpers
function Write-Log {
    param([string]$Message, [string]$Color = 'Gray')
    $line = '{0:HH:mm:ss.fff}  {1}' -f (Get-Date), $Message
    Write-Host $line -ForegroundColor $Color
    if ($LogPath) { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 }
}

function ConvertTo-B64 {
    param([string]$Text)
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text))
}

function Set-SmtpIo {
    param([System.IO.Stream]$Stream)
    $enc = [System.Text.UTF8Encoding]::new($false)
    $script:Reader = [System.IO.StreamReader]::new($Stream, $enc, $false, 4096, $true)
    $script:Writer = [System.IO.StreamWriter]::new($Stream, $enc, 4096, $true)
    $script:Writer.AutoFlush = $true
}

function Read-SmtpResponse {
    param([int[]]$Expect, [string]$Context = 'connect')
    $lines = [System.Collections.Generic.List[string]]::new()
    do {
        $line = $script:Reader.ReadLine()
        if ($null -eq $line) { throw "Connection closed by server (after $Context)" }
        $lines.Add($line)
        Write-Log "S: $line" 'DarkGray'
    } while ($line.Length -gt 3 -and $line[3] -eq '-')

    $code = 0
    if (-not [int]::TryParse($line.Substring(0, [Math]::Min(3, $line.Length)), [ref]$code)) {
        throw "Invalid SMTP reply: $line"
    }
    if ($Expect -and $code -notin $Expect) {
        throw "Unexpected reply to $Context : $($lines -join ' | ')"
    }
    [pscustomobject]@{ Code = $code; Lines = $lines.ToArray() }
}

function Send-SmtpCommand {
    param([string]$Command, [int[]]$Expect, [string]$LogAs)
    # LogAs keeps secrets out of the log and out of exception text
    $shown = if ($LogAs) { $LogAs } else { $Command }
    Write-Log "C: $shown" 'White'
    $script:Writer.Write("$Command`r`n")
    Read-SmtpResponse -Expect $Expect -Context "'$shown'"
}

function Get-EhloCaps {
    $r = Send-SmtpCommand "EHLO $HeloName" 250
    $r.Lines | Where-Object { $_.Length -gt 4 } | ForEach-Object { $_.Substring(4).Trim() }
}

function Start-Tls {
    param([System.IO.Stream]$InnerStream)
    $script:Stage = 'TLS handshake'
    $s = [System.Net.Security.SslStream]::new($InnerStream, $false, $script:CertCallback)
    $s.ReadTimeout = $TimeoutSec * 1000
    $s.WriteTimeout = $TimeoutSec * 1000
    $s.AuthenticateAsClient($SmtpServer, $null, $script:SslProto, $true)

    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($s.RemoteCertificate)
    $tls = '{0}, cipher {1} {2}-bit, hash {3}, kex {4}' -f $s.SslProtocol, $s.CipherAlgorithm, $s.CipherStrength, $s.HashAlgorithm, $s.KeyExchangeAlgorithm
    if ($s.PSObject.Properties['NegotiatedCipherSuite']) { $tls += ", suite $($s.NegotiatedCipherSuite)" }
    Write-Log "TLS OK: $tls" 'Green'
    Write-Log "Cert subject : $($cert.Subject)"
    Write-Log "Cert issuer  : $($cert.Issuer)"
    Write-Log "Cert valid   : $($cert.NotBefore) - $($cert.NotAfter)"
    Write-Log "Cert thumb   : $($cert.Thumbprint)"
    $san = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
    if ($san) { Write-Log "Cert SAN     : $($san.Format($false))" }
    if ("$script:CertErrors" -eq 'None') {
        Write-Log 'Cert check   : OK' 'Green'
    } else {
        Write-Log "Cert check   : $script:CertErrors $script:ChainStatus (ignored by -SkipCertificateCheck)" 'Yellow'
    }

    Set-SmtpIo $s
    $s
}

function Get-Hint {
    param([string]$Text, [string]$Stage)
    if ($Stage -eq 'AUTH' -and $Text -match 'timed out|did not properly respond|closed by server') {
        return 'Server stopped responding after credentials were sent - typical for a rejected login (tarpit/disconnect). Verify username/password, app password (MFA), SMTP AUTH enabled for the mailbox.'
    }
    switch -Regex ($Text) {
        'No such host|not known|could not be resolved' { return 'DNS resolution failed - check server name and DNS settings.' }
        'actively refused' { return 'Port is closed on the server - check port number and that the service listens on it.' }
        'timed out|did not properly respond|failed to respond' { return 'No response - port blocked by firewall/ISP/AV, or server not listening. Check with: Test-NetConnection -ComputerName <server> -Port <port>' }
        'certificate is invalid|RemoteCertificate' { return "Certificate rejected ($script:CertErrors $script:ChainStatus). Use the FQDN listed in the cert SAN, check chain/expiry. -SkipCertificateCheck is for diagnostics only." }
        'common algorithm|handshake failed|unexpected packet format|frame size' { return 'TLS negotiation failed - try -TlsProtocol SystemDefault or Tls13, or the port does not use the expected mode (465 = implicit TLS, 587 = STARTTLS).' }
        '\b535\b' { return 'Authentication rejected - wrong username/password, app password required (MFA), or SMTP AUTH disabled for the mailbox/tenant.' }
        '\b534\b' { return 'Provider requires a stronger auth method (often OAuth2 or app password).' }
        '\b530\b' { return 'Server requires authentication or STARTTLS before this command.' }
        '\b55[0-4]\b' { return 'Sender/recipient rejected - From must match the authenticated mailbox (or have SendAs rights); check relay restrictions.' }
        '\b4\d\d\b' { return 'Temporary server error - retry later; check server-side throttling/greylisting.' }
    }
}
#endregion

#region Init
if (-not $Credential) { $Credential = Get-Credential -Message "SMTP credentials for $SmtpServer" }
if (-not $HeloName) {
    $ipg = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $HeloName = if ($ipg.DomainName) { "$($ipg.HostName).$($ipg.DomainName)" } else { $ipg.HostName }
}

$implicitTls = $Port -eq 465
$mode = if ($implicitTls) { 'Implicit TLS (SMTPS)' } else { 'STARTTLS' }
$script:SslProto = switch ($TlsProtocol) {
    'Tls12'         { [System.Security.Authentication.SslProtocols]::Tls12 }
    'Tls13'         { [System.Security.Authentication.SslProtocols]12288 }
    'SystemDefault' { [System.Security.Authentication.SslProtocols]::None }
}

$script:Stage = 'Init'
$script:CertErrors = 'n/a'
$script:ChainStatus = ''
$script:SkipCert = $SkipCertificateCheck.IsPresent
$script:CertCallback = [System.Net.Security.RemoteCertificateValidationCallback]{
    param($sender, $certificate, $chain, $sslPolicyErrors)
    $script:CertErrors = $sslPolicyErrors
    if ($chain -and $chain.ChainStatus) {
        $script:ChainStatus = '[' + (($chain.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join '; ') + ']'
    }
    ($sslPolicyErrors -eq [System.Net.Security.SslPolicyErrors]::None) -or $script:SkipCert
}

$tcp = $null
$ssl = $null
$success = $false
$queueReply = $null
$user = $Credential.UserName
$pass = $Credential.GetNetworkCredential().Password
#endregion

try {
    Write-Log "Target: ${SmtpServer}:$Port | Mode: $mode | TLS: $TlsProtocol | User: $user | HELO: $HeloName" 'Cyan'
    Write-Log "Host: $env:COMPUTERNAME | PowerShell $($PSVersionTable.PSVersion) | $([System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription)" 'Cyan'

    # DNS
    $script:Stage = 'DNS'
    $addrs = [System.Net.Dns]::GetHostAddresses($SmtpServer) | ForEach-Object { $_.ToString() }
    Write-Log "DNS OK: $($addrs -join ', ')" 'Green'

    # TCP
    $script:Stage = 'TCP connect'
    $tcp = [System.Net.Sockets.TcpClient]::new()
    $tcp.ReceiveTimeout = $TimeoutSec * 1000
    $tcp.SendTimeout = $TimeoutSec * 1000
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $tcp.ConnectAsync($SmtpServer, $Port).Wait($TimeoutSec * 1000)) {
        throw "TCP connect timed out after $TimeoutSec s"
    }
    Write-Log "TCP OK: connected to $($tcp.Client.RemoteEndPoint) in $($sw.ElapsedMilliseconds) ms" 'Green'
    $stream = $tcp.GetStream()

    # TLS (implicit) + greeting
    if ($implicitTls) { $ssl = Start-Tls $stream } else { Set-SmtpIo $stream }
    $script:Stage = 'SMTP greeting'
    $null = Read-SmtpResponse -Expect 220 -Context 'connect (greeting)'

    # EHLO / STARTTLS
    $script:Stage = 'EHLO'
    $caps = Get-EhloCaps
    if (-not $implicitTls) {
        if ($caps -notcontains 'STARTTLS') {
            throw "Server does not advertise STARTTLS on port $Port - refusing to send credentials in clear text"
        }
        $script:Stage = 'STARTTLS'
        $null = Send-SmtpCommand 'STARTTLS' 220
        $ssl = Start-Tls $stream
        $script:Stage = 'EHLO (after TLS)'
        $caps = Get-EhloCaps
    }

    # AUTH
    $script:Stage = 'AUTH'
    $authLine = $caps | Where-Object { $_ -match '^AUTH[ =]' } | Select-Object -First 1
    if (-not $authLine) { throw 'Server does not advertise AUTH after TLS' }
    $mechs = ($authLine -replace '^AUTH[ =]', '').Trim() -split '\s+'
    Write-Log "AUTH offered: $($mechs -join ', ')" 'Cyan'

    $method = if ($AuthMethod -ne 'Auto') { $AuthMethod }
              elseif ($mechs -contains 'PLAIN') { 'PLAIN' }
              elseif ($mechs -contains 'LOGIN') { 'LOGIN' }
              else { throw "No supported AUTH mechanism (PLAIN/LOGIN). Offered: $($mechs -join ', ')" }

    if ($method -eq 'PLAIN') {
        $null = Send-SmtpCommand ('AUTH PLAIN ' + (ConvertTo-B64 "`0$user`0$pass")) 235 -LogAs 'AUTH PLAIN ********'
    } else {
        $null = Send-SmtpCommand 'AUTH LOGIN' 334
        $null = Send-SmtpCommand (ConvertTo-B64 $user) 334 -LogAs "<username: $user>"
        $null = Send-SmtpCommand (ConvertTo-B64 $pass) 235 -LogAs '<password ********>'
    }
    Write-Log "AUTH OK: $user via $method" 'Green'

    # Envelope
    $script:Stage = 'MAIL FROM'
    $null = Send-SmtpCommand "MAIL FROM:<$From>" 250
    $script:Stage = 'RCPT TO'
    foreach ($rcpt in $To) { $null = Send-SmtpCommand "RCPT TO:<$rcpt>" 250, 251 }

    # Message
    $script:Stage = 'DATA'
    $null = Send-SmtpCommand 'DATA' 354

    $bodyText = 'TEST Mail - ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')

    $date = (Get-Date).ToString('ddd, dd MMM yyyy HH:mm:ss zzz', [Globalization.CultureInfo]::InvariantCulture) -replace '([+-]\d\d):(\d\d)$', '$1$2'
    $headers = @(
        "From: <$From>"
        'To: ' + (($To | ForEach-Object { "<$_>" }) -join ', ')
        'Subject: =?UTF-8?B?' + (ConvertTo-B64 $Subject) + '?='
        "Date: $date"
        "Message-ID: <$([guid]::NewGuid())@$HeloName>"
        'MIME-Version: 1.0'
        'Content-Type: text/plain; charset=utf-8'
        'Content-Transfer-Encoding: base64'
        'X-Mailer: Test-SmtpSend.ps1'
    )
    $bodyB64 = ((ConvertTo-B64 $bodyText) -replace '(.{76})', "`$1`r`n").TrimEnd()
    $message = ($headers -join "`r`n") + "`r`n`r`n" + $bodyB64

    Write-Log "C: <message, $($message.Length) bytes>" 'White'
    Write-Log 'C: .' 'White'
    $script:Writer.Write($message + "`r`n.`r`n")
    $queueReply = (Read-SmtpResponse -Expect 250 -Context 'end of DATA').Lines[-1]
    $success = $true
    Write-Log "SEND OK: $queueReply" 'Green'

    $script:Stage = 'QUIT'
    try { $null = Send-SmtpCommand 'QUIT' 221 } catch { Write-Log "QUIT warning: $($_.Exception.Message)" 'Yellow' }
}
catch {
    $msgs = @()
    $ex = $_.Exception
    while ($ex) { $msgs += $ex.Message; $ex = $ex.InnerException }
    $msgs = $msgs | Select-Object -Unique
    Write-Log "FAILED at stage: $script:Stage" 'Red'
    $msgs | ForEach-Object { Write-Log "  $_" 'Red' }
    $hint = Get-Hint -Text ($msgs -join ' ') -Stage $script:Stage
    if ($hint) { Write-Log "Hint: $hint" 'Yellow' }
}
finally {
    $pass = $null
    if ($ssl) { $ssl.Close() }
    if ($tcp) { $tcp.Close() }
}

[pscustomobject]@{
    Success     = $success
    Server      = $SmtpServer
    Port        = $Port
    Mode        = $mode
    FailedStage = if ($success) { $null } else { $script:Stage }
    CertErrors  = "$script:CertErrors"
    ServerReply = $queueReply
}
if (-not $success) { exit 1 }