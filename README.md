# 🔐 SecretVault

**Detect exposed secrets in your code with AI-powered pattern matching and entropy analysis.**

SecretVault is an open-source security tool that scans your code, GitHub repositories, and files for exposed secrets like API keys, database credentials, private keys, and tokens. Built for the hacker and security community.

[![GitHub stars](https://img.shields.io/github/stars/Drkemp187/secretvault?style=social)](https://github.com/Drkemp187/secretvault)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## 🚀 Features

- **20+ Secret Types Detected**
  - AWS Access Keys & Secrets
  - GitHub, GitLab, and other OAuth tokens
  - Database credentials (MongoDB, PostgreSQL, MySQL)
  - Private keys (RSA, OpenSSH, PGP)
  - API keys (Stripe, Twilio, SendGrid, Slack)
  - JWT tokens and Firebase keys
  - High-entropy strings (potential secrets)

- **Multiple Scanning Methods**
  - Pattern matching for known secret formats
  - Shannon entropy analysis for obfuscated secrets
  - Severity classification (CRITICAL, HIGH, MEDIUM, LOW)

- **Flexible Scanning**
  - Scan local files and directories
  - Scan public GitHub repositories
  - Scan private repos with authentication
  - Web dashboard for easy access
  - CLI tool for automation

- **Beautiful Reports**
  - HTML reports with severity breakdown
  - Actionable remediation recommendations
  - Export results for compliance

## 📦 Installation

### Option 1: CLI Tool

```bash
npm install -g secretvault
secretvault
```

### Option 2: Web Dashboard

```bash
git clone https://github.com/Drkemp187/secretvault.git
cd secretvault
npm install
npm start
```

Then open `http://localhost:3000` in your browser.

### Option 3: Docker

```bash
docker build -t secretvault .
docker run -p 3000:3000 secretvault
```

## 🎯 Quick Start

### CLI Usage

```bash
# Interactive mode
secretvault

# Scan a directory
secretvault scan ./my-project

# Scan a GitHub repository
secretvault scan github:torvalds/linux

# Generate HTML report
secretvault scan ./my-project --report report.html
```

### Web Dashboard

1. Start the server: `npm start`
2. Open `http://localhost:3000`
3. Choose to scan code or a GitHub repository
4. View results with severity breakdown
5. Export HTML report

### Programmatic Usage

```javascript
const { detectSecrets } = require('secretvault');

const code = `
  const apiKey = 'sk_live_XXXXXXXXXXXXXXXXXXXX';
  const password = 'super_secret_password_123';
`;

const secrets = detectSecrets(code, 'config.js');
console.log(secrets);
// Output:
// [
//   {
//     type: 'stripe_key',
//     severity: 'CRITICAL',
//     line: 2,
//     content: 'sk_live_XXXXXXXXXXXXXXXXXXXX',
//     file: 'config.js'
//   },
//   {
//     type: 'password_assignment',
//     severity: 'MEDIUM',
//     line: 3,
//     content: 'super_secret_password_123',
//     file: 'config.js'
//   }
// ]
```

## 🔍 Supported Secret Types

| Secret Type | Severity | Example |
|-------------|----------|---------|
| AWS Access Key | CRITICAL | `AKIA1234567890ABCDEF` |
| AWS Secret Key | CRITICAL | `aws_secret_access_key=...` |
| GitHub Token | CRITICAL | `ghp_XXXXXXXXXXXXXXXXXXXX` |
| GitLab Token | CRITICAL | `glpat-abcdefghijklmnop` |
| Private Keys | CRITICAL | `-----BEGIN RSA PRIVATE KEY-----` |
| Database URIs | HIGH | `mongodb+srv://user:pass@host` |
| Stripe Keys | HIGH | `sk_live_XXXXXXXXXXXXXXXXXXXX` |
| Slack Tokens | HIGH | `xoxb-1234567890-1234567890-...` |
| JWT Tokens | MEDIUM | `eyJ0eXAiOiJKV1QiLCJhbGc...` |
| API Keys | MEDIUM | `api_key=1234567890abcdef` |
| High Entropy Strings | LOW | Any 20+ char string with high entropy |

## ⚠️ Responsible Disclosure

If you discover exposed secrets in public repositories:

1. **Do NOT** publicly disclose the secret
2. **Contact** the repository owner privately
3. **Report** to GitHub's security team if necessary
4. **Wait** for confirmation before public disclosure

## 🛡️ Best Practices

After running SecretVault:

1. **Immediately rotate** all exposed credentials
2. **Review git history** for when secrets were exposed
3. **Add to .gitignore** to prevent future leaks
4. **Use environment variables** for sensitive data
5. **Enable branch protection** on GitHub
6. **Use pre-commit hooks** to catch secrets before commit

### Pre-commit Hook Example

```bash
# .git/hooks/pre-commit
#!/bin/bash
secretvault scan . --exit-code
```

## 🚀 Use Cases

- **Security Audits**: Find secrets in your codebase
- **CI/CD Integration**: Scan repositories before deployment
- **Bug Bounty Hunting**: Discover exposed credentials in public repos
- **Compliance**: Generate reports for security audits
- **DevSecOps**: Automate secret detection in your pipeline

## 📊 API Reference

### POST /api/scan

Scan code for secrets.

**Request:**
```json
{
  "code": "const apiKey = 'sk_live_...'",
  "filename": "config.js"
}
```

**Response:**
```json
{
  "success": true,
  "totalSecrets": 1,
  "bySeverity": {
    "CRITICAL": [{ ... }],
    "HIGH": [],
    "MEDIUM": [],
    "LOW": []
  },
  "secrets": [{ ... }]
}
```

### POST /api/scan-github

Scan a GitHub repository.

**Request:**
```json
{
  "owner": "torvalds",
  "repo": "linux",
  "token": "ghp_..." // optional
}
```

**Response:**
```json
{
  "success": true,
  "repository": "torvalds/linux",
  "totalSecrets": 5,
  "bySeverity": { ... },
  "secrets": [ ... ]
}
```

## 🤝 Contributing

We welcome contributions! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Areas for Contribution

- Add more secret patterns
- Improve entropy detection algorithm
- Add support for more platforms (GitLab, Bitbucket)
- Improve UI/UX
- Add more tests
- Documentation improvements

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⭐ Support

If you find SecretVault useful, please:

- ⭐ Star this repository
- 🐛 Report bugs and issues
- 💡 Suggest new features
- 🤝 Contribute code
- 📢 Share with your network

## 🔗 Links

- [GitHub Repository](https://github.com/Drkemp187/secretvault)
- [Issue Tracker](https://github.com/Drkemp187/secretvault/issues)
- [Discussions](https://github.com/Drkemp187/secretvault/discussions)

## ⚡ Sponsors

SecretVault is free and open source. If you'd like to support development:

- [GitHub Sponsors](https://github.com/sponsors/Drkemp187)
- [Buy Me a Coffee](https://buymeacoffee.com/drkemp187)
- [Patreon](https://patreon.com/drkemp187)

---

**Made with ❤️ for the security community**

*SecretVault - Detect secrets before they become disasters.*
