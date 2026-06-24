/**
 * SecretVault Backend API
 * Express server for web dashboard and GitHub integration
 */

const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const axios = require('axios');
const { detectSecrets, scanGitHubRepo } = require('./lib/detector');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.static('public'));

/**
 * Health check endpoint
 */
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', version: '1.0.0' });
});

/**
 * Scan code endpoint
 */
app.post('/api/scan', (req, res) => {
  try {
    const { code, filename = 'code.txt' } = req.body;
    
    if (!code) {
      return res.status(400).json({ error: 'Code content is required' });
    }
    
    const secrets = detectSecrets(code, filename);
    
    // Group by severity
    const bySeverity = {
      CRITICAL: [],
      HIGH: [],
      MEDIUM: [],
      LOW: [],
    };
    
    secrets.forEach(secret => {
      bySeverity[secret.severity].push(secret);
    });
    
    res.json({
      success: true,
      totalSecrets: secrets.length,
      bySeverity,
      secrets,
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

/**
 * Scan GitHub repository endpoint
 */
app.post('/api/scan-github', async (req, res) => {
  try {
    const { owner, repo, token } = req.body;
    
    if (!owner || !repo) {
      return res.status(400).json({ error: 'Owner and repo are required' });
    }
    
    const secrets = await scanGitHubRepo(owner, repo, token);
    
    // Group by severity
    const bySeverity = {
      CRITICAL: [],
      HIGH: [],
      MEDIUM: [],
      LOW: [],
    };
    
    secrets.forEach(secret => {
      bySeverity[secret.severity].push(secret);
    });
    
    res.json({
      success: true,
      repository: `${owner}/${repo}`,
      totalSecrets: secrets.length,
      bySeverity,
      secrets,
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

/**
 * Get statistics endpoint
 */
app.get('/api/stats', (req, res) => {
  res.json({
    version: '1.0.0',
    secretTypes: 20,
    detectionMethods: ['pattern_matching', 'entropy_analysis'],
    supportedPlatforms: ['github', 'local_files'],
  });
});

/**
 * Error handling middleware
 */
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Internal server error' });
});

// Start server
app.listen(PORT, () => {
  console.log(`🚀 SecretVault API running on http://localhost:${PORT}`);
  console.log(`📊 Dashboard: http://localhost:${PORT}`);
});
