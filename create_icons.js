const fs = require('fs');
const path = require('path');

// Ensure icons directory exists
const iconsDir = path.join(__dirname, 'icons');
if (!fs.existsSync(iconsDir)) {
  fs.mkdirSync(iconsDir, { recursive: true });
}

// Generate an SVG icon representing Privox Tactical Shield
const svgIcon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <defs>
    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#1b1d24"/>
      <stop offset="100%" stop-color="#0a0b0e"/>
    </linearGradient>
    <linearGradient id="shieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#2563eb"/>
    </linearGradient>
    <linearGradient id="coreGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#10b981"/>
      <stop offset="100%" stop-color="#059669"/>
    </linearGradient>
  </defs>
  
  <!-- Outer Rounded Shield Chassis -->
  <rect width="128" height="128" rx="28" fill="url(#bgGrad)" stroke="#2e323e" stroke-width="2"/>
  
  <!-- Shield Outer Path -->
  <path d="M 64 20 L 96 34 C 96 68 84 94 64 108 C 44 94 32 68 32 34 Z" fill="url(#shieldGrad)" opacity="0.95" stroke="#7dd3fc" stroke-width="2"/>
  
  <!-- Inner Tactical Lock Core -->
  <circle cx="64" cy="56" r="14" fill="#090a0e" stroke="#38bdf8" stroke-width="3"/>
  <circle cx="64" cy="56" r="6" fill="url(#coreGrad)"/>
  <rect x="59" y="56" width="10" height="18" rx="2" fill="#090a0e" stroke="#38bdf8" stroke-width="2"/>
  
  <!-- Corner Hardware Rivets -->
  <circle cx="14" cy="14" r="3" fill="#474f5e"/>
  <circle cx="114" cy="14" r="3" fill="#474f5e"/>
  <circle cx="14" cy="114" r="3" fill="#474f5e"/>
  <circle cx="114" cy="114" r="3" fill="#474f5e"/>
</svg>`;

fs.writeFileSync(path.join(iconsDir, 'icon.svg'), svgIcon);
console.log('Created icons/icon.svg');
