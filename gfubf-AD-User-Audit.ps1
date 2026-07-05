<#
.SYNOPSIS
    Active Directory User Audit Tool

.DESCRIPTION
    Script para auditoria de usuários do Active Directory.

.AUTHOR
    Gleidson Bastos de Melo

.VERSION
    1.0.0
#>

# ==================================================
# Cada parte abaixo já está comentada com sua funcionalidade.
# ==================================================


[CmdletBinding(DefaultParameterSetName = "Single")]

param(

    [Parameter(
        Mandatory = $true,
        ParameterSetName = "Single"
    )]
    [ValidateNotNullOrEmpty()]
    [string]$UserName,

    [Parameter(
        Mandatory = $true,
        ParameterSetName = "All"
    )]
    [switch]$AllUsers,

    [string]$OutputPath = "."

)

# ==================================================
# Verifica módulo Active Directory
# ==================================================

try {

    Import-Module ActiveDirectory -ErrorAction Stop

}
catch {

    Write-Host ""
    Write-Host "O módulo ActiveDirectory não está instalado." -ForegroundColor Red
    Write-Host ""

    exit

}

# ==================================================
# Configuração do Score de Risco
# ==================================================

$RiskRules = @{

    PasswordNeverExpires = 20

    Inactive90Days = 25

    LockedOut = 15

    ServiceAccount = 20

    NoExpiration = 10

    PrivilegedGroup = 40

}

# ==================================================
# Banner
# ==================================================

Clear-Host

Write-Host ""
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "           AD USER AUDIT TOOL" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host ""

# ==================================================
# Função
# Obtém o gestor
# ==================================================

function Get-Manager {

    param(
        [string]$ManagerDN
    )

    if ([string]::IsNullOrWhiteSpace($ManagerDN)) {

        return "Não definido"

    }

    try {

        return (

            Get-ADUser `
                -Identity $ManagerDN `
                -Properties DisplayName

        ).DisplayName

    }
    catch {

        return "Não encontrado"

    }

}

# ==================================================
# Função
# Obtém os grupos do usuário
# ==================================================

function Get-UserGroups {

    param(

        [array]$MemberOf

    )

    if (!$MemberOf) {

        return @()

    }

    $Groups = foreach ($Group in $MemberOf) {

        try {

            (Get-ADGroup -Identity $Group -ErrorAction Stop).Name

        }
        catch {

            continue

        }

    }

    return $Groups

}

# ==================================================
# Função
# Calcula o Score de Risco
# ==================================================

function Get-RiskAssessment {

    param(

        [Microsoft.ActiveDirectory.Management.ADUser]$User,

        [array]$Groups

    )

    $Score = 0
    $Flags = @()

    # Senha nunca expira
    if ($User.Enabled -and $User.PasswordNeverExpires) {

        $Score += $RiskRules.PasswordNeverExpires
        $Flags += "Senha nunca expira"

    }

    # Conta inativa há mais de 90 dias
    if ($User.Enabled -and
        $User.LastLogonDate -and
        $User.LastLogonDate -lt (Get-Date).AddDays(-90)) {

        $Score += $RiskRules.Inactive90Days
        $Flags += "Conta inativa (+90 dias)"

    }

    # Conta bloqueada
    if ($User.LockedOut) {

        $Score += $RiskRules.LockedOut
        $Flags += "Conta bloqueada"

    }

    # Conta de serviço
    if ($User.ServicePrincipalName) {

        $Score += $RiskRules.ServiceAccount
        $Flags += "Conta de Serviço"

    }

    # Conta sem expiração
    if (-not $User.AccountExpirationDate) {

        $Score += $RiskRules.NoExpiration
        $Flags += "Conta sem expiração"

    }

    # Grupos privilegiados

    $PrivilegedGroups = @(
        "Domain Admins",
        "Enterprise Admins",
        "Administrators"
    )

    $AdminGroups = @()

    foreach ($Group in $Groups) {

        if ($PrivilegedGroups -contains $Group) {

            $AdminGroups += $Group

        }

    }

    if ($AdminGroups.Count -gt 0) {

        $Score += $RiskRules.PrivilegedGroup
        $Flags += "Privilégios elevados"

    }

    # Nível de risco

    if ($Score -ge 70) {

        $Level = "CRÍTICO"

    }
    elseif ($Score -ge 40) {

        $Level = "ALTO"

    }
    elseif ($Score -ge 20) {

        $Level = "MÉDIO"

    }
    else {

        $Level = "BAIXO"

    }

    return [PSCustomObject]@{

        Score = $Score

        Level = $Level

        Flags = ($Flags -join ", ")

        PrivilegedGroups = ($AdminGroups -join ", ")

    }

}

# ==================================================
# Função
# Auditoria do Usuário
# ==================================================

function Get-UserAudit {

    param(

        [Microsoft.ActiveDirectory.Management.ADUser]$User

    )

    $Groups = Get-UserGroups $User.MemberOf

    $Risk = Get-RiskAssessment `
        -User $User `
        -Groups $Groups

    return [PSCustomObject]@{

        NomeCompleto = $User.DisplayName

        Login = $User.SamAccountName

        Email = $User.Mail

        Cargo = $User.Title

        Departamento = $User.Department

        Empresa = $User.Company

        Gestor = Get-Manager $User.Manager

        ContaAtiva = $User.Enabled

        ContaBloqueada = $User.LockedOut

        UltimoLogon = $User.LastLogonDate

        LogonCount = $User.LogonCount

        UltimaTrocaSenha = $User.PasswordLastSet

        SenhaNuncaExpira = $User.PasswordNeverExpires

        ExpiracaoConta = $User.AccountExpirationDate

        DataCriacao = $User.WhenCreated

        UltimaAlteracao = $User.WhenChanged

        Workstations = $User.LogonWorkstations

        HomeDirectory = $User.HomeDirectory

        ScriptLogon = $User.ScriptPath

        SPN = ($User.ServicePrincipalName -join ", ")

        Grupos = ($Groups -join ", ")

        GruposPrivilegiados = $Risk.PrivilegedGroups

        Riscos = $Risk.Flags

        Score = $Risk.Score

        Nivel = $Risk.Level

    }

}

# ==================================================
# Propriedades consultadas no Active Directory
# ==================================================

$Properties = @(
    "DisplayName",
    "SamAccountName",
    "Mail",
    "Title",
    "Department",
    "Company",
    "Manager",
    "Enabled",
    "LockedOut",
    "LastLogonDate",
    "LogonCount",
    "PasswordLastSet",
    "PasswordNeverExpires",
    "WhenCreated",
    "WhenChanged",
    "AccountExpirationDate",
    "MemberOf",
    "LogonWorkstations",
    "HomeDirectory",
    "ScriptPath",
    "ServicePrincipalName"
)

# ==================================================
# Buscar Usuários
# ==================================================

try {

    if ($AllUsers) {

        Write-Host "Buscando usuários do Active Directory..." -ForegroundColor Yellow

        $Users = Get-ADUser `
            -Filter * `
            -Properties $Properties |
            Sort-Object SamAccountName

    }
    else {

        Write-Host "Buscando usuário '$UserName'..." -ForegroundColor Yellow

        $Users = @(
            Get-ADUser `
                -Identity $UserName `
                -Properties $Properties `
                -ErrorAction Stop
        )

    }

}
catch {

    Write-Host ""
    Write-Host "Erro ao localizar usuário(s)." -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Yellow
    exit

}

# ==================================================
# Executar Auditoria
# ==================================================

$Results = @()

$Current = 0
$Total = $Users.Count

foreach ($User in $Users) {

    $Current++

    Write-Progress `
        -Activity "Auditando usuários" `
        -Status "$Current de $Total" `
        -PercentComplete (($Current / $Total) * 100)

    try {

        $Results += Get-UserAudit -User $User

    }
    catch {

        Write-Warning "Erro ao auditar $($User.SamAccountName)."

    }

}

Write-Progress `
    -Activity "Auditando usuários" `
    -Completed

if ($Results.Count -eq 0) {

    Write-Host ""
    Write-Host "Nenhum resultado encontrado." -ForegroundColor Red
    exit

}

# ==================================================
# Ordenar Resultados
# ==================================================

$Results = $Results | Sort-Object `
    @{Expression="Score";Descending=$true},
    NomeCompleto

# ==================================================
# Exportar CSV
# ==================================================

try {

    if (!(Test-Path $OutputPath)) {

        New-Item `
            -ItemType Directory `
            -Path $OutputPath `
            -Force | Out-Null

    }

    $Date = Get-Date -Format "yyyyMMdd_HHmmss"

    $CsvFile = Join-Path `
        $OutputPath `
        "AD_Audit_$Date.csv"

    $Results | Export-Csv `
        -Path $CsvFile `
        -NoTypeInformation `
        -Encoding UTF8

}
catch {

    Write-Host ""
    Write-Host "Erro ao exportar o relatório CSV." -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Yellow
    exit

}

# ==================================================
# Estatísticas
# ==================================================

$Critical = ($Results | Where-Object {$_.Nivel -eq "CRÍTICO"}).Count
$High     = ($Results | Where-Object {$_.Nivel -eq "ALTO"}).Count
$Medium   = ($Results | Where-Object {$_.Nivel -eq "MÉDIO"}).Count
$Low      = ($Results | Where-Object {$_.Nivel -eq "BAIXO"}).Count

# ==================================================
# Exibir Resumo
# ==================================================

Write-Host ""
Write-Host "==============================================" -ForegroundColor Green
Write-Host "          AUDITORIA CONCLUÍDA" -ForegroundColor Green
Write-Host "==============================================" -ForegroundColor Green
Write-Host ""

Write-Host ("Usuários Auditados : {0}" -f $Results.Count)
Write-Host ("Relatório CSV      : {0}" -f $CsvFile)

Write-Host ""
Write-Host "Resumo de Risco"
Write-Host "---------------"

Write-Host ("Crítico : {0}" -f $Critical) -ForegroundColor Red
Write-Host ("Alto    : {0}" -f $High) -ForegroundColor DarkYellow
Write-Host ("Médio   : {0}" -f $Medium) -ForegroundColor Yellow
Write-Host ("Baixo   : {0}" -f $Low) -ForegroundColor Green

Write-Host ""

$Results |
    Format-Table `
        Login,
        NomeCompleto,
        Nivel,
        Score `
        -AutoSize

Write-Host ""
Write-Host "Arquivo gerado com sucesso!" -ForegroundColor Green
Write-Host ""
