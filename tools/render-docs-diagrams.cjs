// Developer-only renderer. Readers get static SVGs, including on offline builds.
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const dir = path.resolve(__dirname, '../docs/assets/diagrams');

async function render() {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  try {
    const page = await browser.newPage({ offline: true });
    // Swing cannot display inline SVG. Keep a high-resolution local copy for the reader.
    const out = path.resolve(__dirname, '../resources/diagrams');
    fs.mkdirSync(out, { recursive: true });
    async function rasterize(name, svg) {
      const png = await page.evaluate(async data => {
        const img = new Image();
        img.src = 'data:image/svg+xml;base64,' + data;
        await img.decode();
        const canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth * 2;
        canvas.height = img.naturalHeight * 2;
        canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
        return canvas.toDataURL().split(',')[1];
      }, Buffer.from(svg).toString('base64'));
      fs.writeFileSync(path.join(out, name + '.png'), Buffer.from(png, 'base64'));
    }
    if (process.argv.includes('--png-only')) {
      for (const file of fs.readdirSync(dir).filter(f => f.endsWith('.mmd'))) {
        const name = path.basename(file, '.mmd');
        await rasterize(name, fs.readFileSync(path.join(dir, name + '.svg'), 'utf8'));
      }
      return;
    }
    await page.addScriptTag({ path: require.resolve('mermaid/dist/mermaid.min.js') });
    await page.evaluate(() => {
      mermaid.initialize({
        startOnLoad: false, securityLevel: 'strict', htmlLabels: false,
        deterministicIds: true, deterministicIDSeed: 'axiom',
        theme: 'base',
        themeVariables: {
          fontFamily: 'Arial, sans-serif', fontSize: '16px',
          primaryColor: '#f3f6fb', primaryTextColor: '#182d47', primaryBorderColor: '#889ab4',
          lineColor: '#566e89', edgeLabelBackground: '#ffffff'
        },
        flowchart: { curve: 'monotoneY', htmlLabels: false, padding: 11, diagramPadding: 18,
                     nodeSpacing: 24, rankSpacing: 36, useMaxWidth: false }
      });
    });
    for (const file of fs.readdirSync(dir).filter(f => f.endsWith('.mmd')).sort()) {
      const name = path.basename(file, '.mmd');
      const text = fs.readFileSync(path.join(dir, file), 'utf8');
      const svg = await page.evaluate(async ({ name, text }) => {
        const style = '\nclassDef focus fill:#e2f0ff,stroke:#2361a5,color:#123b69,stroke-width:2px'
          + '\nclassDef warn fill:#fff1e5,stroke:#b24a1e,color:#702706';
        const result = await mermaid.render('axiom-' + name, text + style);
        const doc = new DOMParser().parseFromString(result.svg, 'image/svg+xml');
        if (doc.querySelector('parsererror, script, foreignObject, image')) throw Error(name);
        const root = doc.documentElement;
        root.setAttribute('style', 'background:#fff');
        return new XMLSerializer().serializeToString(root);
      }, { name, text });
      fs.writeFileSync(path.join(dir, name + '.svg'), svg + '\n');
      await rasterize(name, svg);
      console.log('Rendered ' + file);
    }
  } finally {
    await browser.close();
  }
}
render().catch(error => { console.error(error); process.exitCode = 1; });
