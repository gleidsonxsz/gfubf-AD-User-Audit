# gfubf-AD-User-Audit

![PowerShell](https://img.shields.io/badge/PowerShell-5.1+-5391FE?logo=powershell&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Stable-success)

A PowerShell tool for auditing Active Directory users, calculating security risk scores, and exporting detailed CSV reports.

Uma ferramenta em PowerShell para auditoria de usuários do Active Directory, cálculo de pontuação de risco e exportação de relatórios detalhados em CSV.

---

## Features | Funcionalidades

### 🇺🇸 English

- Audit a single Active Directory user
- Audit all Active Directory users
- Automatic security risk assessment
- Risk score calculation
- Detection of privileged accounts
- CSV report generation
- Easy to customize
- Built with PowerShell

### 🇧🇷 Português

- Auditoria de um usuário específico
- Auditoria de todos os usuários do Active Directory
- Avaliação automática de riscos
- Cálculo de Score de Risco
- Identificação de contas privilegiadas
- Exportação para CSV
- Fácil de personalizar
- Desenvolvido em PowerShell

---

## Requirements | Requisitos

- Windows PowerShell 5.1 or later
- Active Directory PowerShell Module
- Domain Administrator permissions (recommended)

---

## Usage | Como usar

### Audit a single user

```powershell
.\gfubf-AD-User-Audit.ps1 -UserName username
```

### Audit all users

```powershell
.\gfubf-AD-User-Audit.ps1 -AllUsers
```

### Export the report to a custom directory

```powershell
.\gfubf-AD-User-Audit.ps1 -AllUsers -OutputPath "C:\Reports"
```

---

## 📊 Risk Levels | Níveis de Risco

| Score | Level |
|-------:|:------|
| 0 – 19 | 🟢 Low |
| 20 – 39 | 🟡 Medium |
| 40 – 69 | 🟠 High |
| 70+ | 🔴 Critical |

---

## CSV Report | Relatório CSV

The generated report contains information such as:

O relatório gerado contém informações como:

- Full Name / Nome Completo
- Username / Login
- Email
- Department / Departamento
- Company / Empresa
- Manager / Gestor
- Last Logon
- Password Last Set
- Password Never Expires
- Account Status
- Service Principal Names (SPN)
- Group Membership
- Privileged Groups
- Risk Score
- Risk Level

---

## Project Structure | Estrutura do Projeto

```text
gfubf-AD-User-Audit/
│
├── gfubf-AD-User-Audit.ps1
├── README.md
├── LICENSE
└── .gitignore
```

---

## Example Output | Exemplo de Saída

```text
==============================================
            AD USER AUDIT TOOL
==============================================

Users Audited : 245

Risk Summary

Critical : 4
High     : 16
Medium   : 51
Low      : 174

CSV report exported successfully.
```

---

## Future Improvements | Melhorias Futuras

- HTML Report
- PDF Report
- Email Notifications
- Azure AD / Microsoft Entra ID Support
- Multi-domain Support
- Interactive Dashboard
- JSON Export
- Risk History Comparison

---

## Contributing | Contribuindo

Contributions are welcome!

If you have suggestions, improvements, or bug fixes, feel free to open an Issue or submit a Pull Request.

Contribuições são bem-vindas!

Caso tenha sugestões, melhorias ou correções, fique à vontade para abrir uma Issue ou enviar um Pull Request.

---

## License | Licença

This project is licensed under the **MIT License**.

Este projeto está licenciado sob a **Licença MIT**.

---

## Author

**Gleidson Bastos de Melo**

Infrastructure • Cybersecurity • PowerShell

GitHub: https://github.com/gleidsonxsz