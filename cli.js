#!/usr/bin/env node

/**
 * SecretVault CLI - Command-line interface for secret scanning
 */

const fs = require('fs');
const path = require('path');
const chalk = require('chalk');
const ora = require('ora');
const inquirer = require('inquirer');
const { detectSecrets, scanGitHubRepo } = require('./lib/detector');

const VERSION = '1.0.0';

/**
 * Display banner
 */
function showBanner() {
  console.log(chalk.cyan(`
╔═══════════════════════════════════════╗
║       🔐 SecretVault v${VERSION}          ║
║   GitHub Secret Scanner & Detector    ║
╚═══════════════════════════════════════╝
  `));
}

/**
 * Scan local file or directory
 */
async function scanLocal(targetPath) {
  const spinner = ora('Scanning for secrets...').start();
  const allSecrets = [];
  
  try {
    const stat = fs.statSync(targetPath);
    
    if (stat.isFile()) {
      // Scan single file
      const content = fs.readFileSync(targetPath, 'utf-8');
      const secrets = detectSecrets(content, targetPath);
      allSecrets.push(...secrets);
    } else if (stat.isDirectory()) {
      // Scan directory recursively
      function scanDir(dir) {
        const files = fs.readdirSync(dir);
        
        for (const file of files) {
          // Skip node_modules, .git, etc.
          if (['.git', 'node_modules', '.env.example', 'package-lock.json'].includes(file)) continue;
          
          const filePath = path.join(dir, file);
          const fileStat = fs.statSync(filePath);
          
          if (fileStat.isDirectory()) {
            scanDir(filePath);
          } else if (fileStat.isFile()) {
            // Skip binary files
            if (['.png', '.jpg', '.gif', '.zip', '.exe', '.bin'].some(ext => file.endsWith(ext))) continue;
            
            try {
              const content = fs.readFileSync(filePath, 'utf-8');
              const secrets = detectSecrets(content, filePath);
              allSecrets.push(...secrets);
            } catch (err) {
              // Skip files that can't be read
            }
          }
        }
      }
      
      scanDir(targetPath);
    }
    
    spinner.succeed(`Scan complete! Found ${allSecrets.length} potential secrets.`);
    return allSecrets;
  } catch (error) {
    spinner.fail(`Error scanning: ${error.message}`);
    return [];
  }
}

/**
 * Format and display results
 */
function displayResults(secrets) {
  if (secrets.length === 0) {
    console.log(chalk.green('\n✅ No secrets detected!\n'));
    return;
  }
  
  // Group by severity
  const bySeverity = {};
  secrets.forEach(secret => {
    if (!bySeverity[secret.severity]) {
      bySeverity[secret.severity] = [];
    }
    bySeverity[secret.severity].push(secret);
  });
  
  console.log(chalk.red.bold('\n⚠️  SECRETS DETECTED:\n'));
  
  const severityOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  
  for (const severity of severityOrder) {
    if (bySeverity[severity]) {
      const color = severity === 'CRITICAL' ? chalk.red : severity === 'HIGH' ? chalk.yellow : chalk.blue;
      console.log(color.bold(`\n${severity} (${bySeverity[severity].length}):`));
      
      bySeverity[severity].forEach((secret, idx) => {
        console.log(chalk.gray(`  ${idx + 1}. ${secret.type}`));
        console.log(chalk.gray(`     File: ${secret.file}:${secret.line}`));
        console.log(chalk.gray(`     Content: ${secret.content}`));
      });
    }
  }
  
  console.log('\n');
}

/**
 * Generate HTML report
 */
function generateReport(secrets, outputPath = 'secretvault-report.html') {
  const timestamp = new Date().toISOString();
  const severityCounts = {
    CRITICAL: secrets.filter(s => s.severity === 'CRITICAL').length,
    HIGH: secrets.filter(s => s.severity === 'HIGH').length,
    MEDIUM: secrets.filter(s => s.severity === 'MEDIUM').length,
    LOW: secrets.filter(s => s.severity === 'LOW').length,
  };
  
  const html = `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SecretVault Report</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
      font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
      background: #0d1117;
      color: #c9d1d9;
      padding: 20px;
    }
    .container { max-width: 1200px; margin: 0 auto; }
    header {
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
      padding: 40px;
      border-radius: 10px;
      margin-bottom: 30px;
      color: white;
    }
    h1 { font-size: 2.5em; margin-bottom: 10px; }
    .timestamp { opacity: 0.9; font-size: 0.9em; }
    .stats {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 20px;
      margin-bottom: 30px;
    }
    .stat-card {
      background: #161b22;
      padding: 20px;
      border-radius: 8px;
      border-left: 4px solid #667eea;
      text-align: center;
    }
    .stat-card.critical { border-left-color: #f85149; }
    .stat-card.high { border-left-color: #d29922; }
    .stat-card.medium { border-left-color: #1f6feb; }
    .stat-card.low { border-left-color: #3fb950; }
    .stat-number {
      font-size: 2em;
      font-weight: bold;
      margin-bottom: 5px;
    }
    .stat-label { font-size: 0.9em; opacity: 0.8; }
    .secrets-list { margin-top: 30px; }
    .secret-item {
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 8px;
      padding: 20px;
      margin-bottom: 15px;
      border-left: 4px solid #667eea;
    }
    .secret-item.critical { border-left-color: #f85149; }
    .secret-item.high { border-left-color: #d29922; }
    .secret-item.medium { border-left-color: #1f6feb; }
    .secret-item.low { border-left-color: #3fb950; }
    .secret-type {
      font-weight: bold;
      font-size: 1.1em;
      margin-bottom: 10px;
    }
    .secret-details {
      font-size: 0.9em;
      opacity: 0.8;
      margin: 5px 0;
    }
    .severity-badge {
      display: inline-block;
      padding: 4px 12px;
      border-radius: 20px;
      font-size: 0.85em;
      font-weight: bold;
      margin-top: 10px;
    }
    .severity-badge.critical { background: #f85149; color: white; }
    .severity-badge.high { background: #d29922; color: white; }
    .severity-badge.medium { background: #1f6feb; color: white; }
    .severity-badge.low { background: #3fb950; color: white; }
    .recommendations {
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 8px;
      padding: 20px;
      margin-top: 30px;
    }
    .recommendations h3 { margin-bottom: 15px; color: #79c0ff; }
    .recommendations li { margin-left: 20px; margin-bottom: 10px; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>🔐 SecretVault Report</h1>
      <p class="timestamp">Generated: ${timestamp}</p>
    </header>
    
    <div class="stats">
      <div class="stat-card critical">
        <div class="stat-number">${severityCounts.CRITICAL}</div>
        <div class="stat-label">CRITICAL</div>
      </div>
      <div class="stat-card high">
        <div class="stat-number">${severityCounts.HIGH}</div>
        <div class="stat-label">HIGH</div>
      </div>
      <div class="stat-card medium">
        <div class="stat-number">${severityCounts.MEDIUM}</div>
        <div class="stat-label">MEDIUM</div>
      </div>
      <div class="stat-card low">
        <div class="stat-number">${severityCounts.LOW}</div>
        <div class="stat-label">LOW</div>
      </div>
    </div>
    
    <div class="secrets-list">
      <h2>Detected Secrets</h2>
      ${secrets.map(secret => `
        <div class="secret-item ${secret.severity.toLowerCase()}">
          <div class="secret-type">${secret.type}</div>
          <div class="secret-details">📁 File: <code>${secret.file}</code></div>
          <div class="secret-details">📍 Line: ${secret.line}</div>
          <div class="secret-details">🔍 Content: <code>${secret.content}</code></div>
          <span class="severity-badge ${secret.severity.toLowerCase()}">${secret.severity}</span>
        </div>
      `).join('')}
    </div>
    
    <div class="recommendations">
      <h3>🛡️ Recommendations</h3>
      <ul>
        <li>Immediately rotate all exposed credentials</li>
        <li>Review git history for secret exposure timeline</li>
        <li>Add secrets to .gitignore to prevent future leaks</li>
        <li>Use environment variables for sensitive data</li>
        <li>Consider using git-secrets or pre-commit hooks</li>
        <li>Enable branch protection rules on GitHub</li>
      </ul>
    </div>
  </div>
</body>
</html>
  `;
  
  fs.writeFileSync(outputPath, html);
  return outputPath;
}

/**
 * Main CLI handler
 */
async function main() {
  showBanner();
  
  const answers = await inquirer.prompt([
    {
      type: 'list',
      name: 'mode',
      message: 'What would you like to scan?',
      choices: [
        { name: 'Local File or Directory', value: 'local' },
        { name: 'GitHub Repository', value: 'github' },
        { name: 'Exit', value: 'exit' },
      ],
    },
  ]);
  
  if (answers.mode === 'exit') {
    console.log(chalk.cyan('Goodbye! 👋\n'));
    process.exit(0);
  }
  
  let secrets = [];
  
  if (answers.mode === 'local') {
    const pathAnswers = await inquirer.prompt([
      {
        type: 'input',
        name: 'path',
        message: 'Enter file or directory path:',
        default: '.',
      },
    ]);
    
    secrets = await scanLocal(pathAnswers.path);
  } else if (answers.mode === 'github') {
    const githubAnswers = await inquirer.prompt([
      {
        type: 'input',
        name: 'owner',
        message: 'GitHub repository owner:',
      },
      {
        type: 'input',
        name: 'repo',
        message: 'GitHub repository name:',
      },
      {
        type: 'input',
        name: 'token',
        message: 'GitHub personal access token (leave blank for public repos):',
      },
    ]);
    
    const spinner = ora('Scanning GitHub repository...').start();
    try {
      secrets = await scanGitHubRepo(githubAnswers.owner, githubAnswers.repo, githubAnswers.token);
      spinner.succeed('Scan complete!');
    } catch (error) {
      spinner.fail(`Error: ${error.message}`);
    }
  }
  
  displayResults(secrets);
  
  if (secrets.length > 0) {
    const reportAnswers = await inquirer.prompt([
      {
        type: 'confirm',
        name: 'generateReport',
        message: 'Generate HTML report?',
        default: true,
      },
    ]);
    
    if (reportAnswers.generateReport) {
      const reportPath = generateReport(secrets);
      console.log(chalk.green(`✅ Report saved to: ${reportPath}\n`));
    }
  }
}

// Run CLI
main().catch(error => {
  console.error(chalk.red(`Error: ${error.message}`));
  process.exit(1);
});
