const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const rootDir = __dirname;
const stagingDir = path.join(rootDir, '.cws_build');
const zipPath = path.join(rootDir, 'privox-webstore.zip');

// Clean previous staging & zip
if (fs.existsSync(stagingDir)) {
  fs.rmSync(stagingDir, { recursive: true, force: true });
}
if (fs.existsSync(zipPath)) {
  fs.unlinkSync(zipPath);
}

fs.mkdirSync(stagingDir, { recursive: true });

function copyRecursive(src, dest) {
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const item of fs.readdirSync(src)) {
      copyRecursive(path.join(src, item), path.join(dest, item));
    }
  } else {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
  }
}

console.log('Staging files for Chrome Web Store package...');

// 1. Copy manifest.json
copyRecursive(path.join(rootDir, 'manifest.json'), path.join(stagingDir, 'manifest.json'));

// 2. Copy dist bundle folder
copyRecursive(path.join(rootDir, 'dist'), path.join(stagingDir, 'dist'));

// 3. Copy src extension pages & styles
copyRecursive(path.join(rootDir, 'src', 'popup.html'), path.join(stagingDir, 'src', 'popup.html'));
copyRecursive(path.join(rootDir, 'src', 'popup.js'), path.join(stagingDir, 'src', 'popup.js'));
copyRecursive(path.join(rootDir, 'src', 'styles.css'), path.join(stagingDir, 'src', 'styles.css'));
copyRecursive(path.join(rootDir, 'src', 'offscreen.html'), path.join(stagingDir, 'src', 'offscreen.html'));

// 4. Copy icons
copyRecursive(path.join(rootDir, 'icons'), path.join(stagingDir, 'icons'));

console.log('Compressing to ZIP...');

// Run PowerShell Compress-Archive on the staging directory contents
const cmd = `powershell -Command "Compress-Archive -Path '${stagingDir}\\*' -DestinationPath '${zipPath}' -Force"`;

try {
  execSync(cmd, { stdio: 'inherit' });
  // Clean up staging folder
  fs.rmSync(stagingDir, { recursive: true, force: true });
  
  const stats = fs.statSync(zipPath);
  const sizeMb = (stats.size / (1024 * 1024)).toFixed(2);
  console.log(`\n🎉 SUCCESS! Extension packaged for Chrome Web Store:`);
  console.log(`📦 File: ${zipPath} (${sizeMb} MB)`);
  console.log(`🚀 Ready to upload to: https://chrome.google.com/webstore/devconsole\n`);
} catch (e) {
  console.error('Failed to create zip package:', e);
}
