import fs from "node:fs";
import path from "node:path";
import { Resvg } from "@resvg/resvg-js";

const rootDir = path.resolve(import.meta.dirname, "..");
const svgDir = path.join(rootDir, "assets", "icons");
const outDir = path.join(rootDir, "src-tauri", "icons");
fs.mkdirSync(outDir, { recursive: true });

function renderPng(svgFile, width) {
  const svg = fs.readFileSync(path.join(svgDir, svgFile), "utf8");
  const resvg = new Resvg(svg, {
    fitTo: { mode: "width", value: width },
  });
  return resvg.render().asPng();
}

/**
 * Wraps PNG-encoded icon frames in a standard Windows ICO container (Vista+ PNG-in-ICO).
 */
function buildIco(pngBuffers) {
  const count = pngBuffers.length;
  const headerSize = 6 + count * 16;
  const parts = [];
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type: ICO
  header.writeUInt16LE(count, 4);
  parts.push(header);

  let offset = headerSize;
  const entries = [];
  for (const { size, data } of pngBuffers) {
    const entry = Buffer.alloc(16);
    entry.writeUInt8(size >= 256 ? 0 : size, 0);
    entry.writeUInt8(size >= 256 ? 0 : size, 1);
    entry.writeUInt8(0, 2); // palette
    entry.writeUInt8(0, 3); // reserved
    entry.writeUInt16LE(1, 4); // planes
    entry.writeUInt16LE(32, 6); // bpp
    entry.writeUInt32LE(data.length, 8);
    entry.writeUInt32LE(offset, 12);
    entries.push(entry);
    offset += data.length;
  }

  parts.push(...entries);
  for (const { data } of pngBuffers) {
    parts.push(data);
  }
  return Buffer.concat(parts);
}

const icon16 = renderPng("lark-app-dark.svg", 16);
const icon24 = renderPng("lark-app-dark.svg", 24);
const icon32 = renderPng("lark-app-dark.svg", 32);
const icon48 = renderPng("lark-app-dark.svg", 48);
const icon64 = renderPng("lark-app-dark.svg", 64);
const icon128 = renderPng("lark-app-dark.svg", 128);
const icon256 = renderPng("lark-app-dark.svg", 256);

fs.writeFileSync(path.join(outDir, "32x32.png"), icon32);
fs.writeFileSync(path.join(outDir, "128x128.png"), icon128);
fs.writeFileSync(path.join(outDir, "icon.png"), icon256);
fs.writeFileSync(
  path.join(outDir, "icon.ico"),
  buildIco([
    { size: 16, data: icon16 },
    { size: 24, data: icon24 },
    { size: 32, data: icon32 },
    { size: 48, data: icon48 },
    { size: 64, data: icon64 },
    { size: 128, data: icon128 },
    { size: 256, data: icon256 },
  ])
);

// System tray icons (32x32 crisp RGBA PNGs)
fs.writeFileSync(path.join(outDir, "tray-off.png"), renderPng("tray-off.svg", 32));
fs.writeFileSync(path.join(outDir, "tray-on.png"), renderPng("tray-on.svg", 32));
fs.writeFileSync(path.join(outDir, "tray-warn.png"), renderPng("tray-warn.svg", 32));

console.log("Generated Tauri app and tray icons in src-tauri/icons/");
