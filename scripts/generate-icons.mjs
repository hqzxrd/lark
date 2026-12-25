import fs from "node:fs";
import path from "node:path";
import { Resvg } from "@resvg/resvg-js";

const ICON_SIZES = [16, 24, 32, 48, 64, 128, 256];
const TRAY_ICONS = ["tray-off", "tray-on", "tray-warn"];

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

const frames = ICON_SIZES.map((size) => ({
  size,
  data: renderPng("lark-app-dark.svg", size),
}));
const frameBySize = new Map(frames.map((frame) => [frame.size, frame.data]));

fs.writeFileSync(path.join(outDir, "32x32.png"), frameBySize.get(32));
fs.writeFileSync(path.join(outDir, "128x128.png"), frameBySize.get(128));
fs.writeFileSync(path.join(outDir, "icon.png"), frameBySize.get(256));
fs.writeFileSync(path.join(outDir, "icon.ico"), buildIco(frames));

for (const name of TRAY_ICONS) {
  fs.writeFileSync(path.join(outDir, `${name}.png`), renderPng(`${name}.svg`, 32));
}

console.log("Generated Tauri app and tray icons in src-tauri/icons/");
