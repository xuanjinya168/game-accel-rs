#!/usr/bin/env node
// Win32 守卫：静态扫描 crates/gui/src/**/*.rs，拦截
// docs/troubleshooting/windows-popup-caption-flash.md 里记录的两个坑。
// 只读源码，不修改任何文件；零第三方依赖（只用 node:fs / node:path），跨平台。
//
// 退出码：0 = 通过，1 = 发现违规，2 = 用法或环境错误。

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCAN_DIR = join('crates', 'gui', 'src');

const RULES = [
  {
    id: 'no-dwmncrp-disabled',
    pattern: /DWMNCRP_DISABLED/,
    why: '不要设置 DWMNCRP_DISABLED：关掉 DWM 非客户区渲染后，DefWindowProc 会改用经典方式把标题栏画到客户区上。',
  },
  {
    id: 'no-i32-to-isize-cast',
    // `\s+` 容忍多余空白；跨行的转换链由下面的“与下一行拼接”那一遍负责。
    pattern: /\bas\s+i32\s+as\s+isize\b/,
    why: 'as i32 as isize 会符号扩展：0x8000_0000u32 as i32 as isize 在 64 位下是 0xFFFF_FFFF_8000_0000。请改成零扩展的 u32 as isize。',
  },
];

const USAGE = `用法: node scripts/check-win32-guards.mjs [--root <仓库根目录>]

静态扫描 crates/gui/src/**/*.rs，拦截 windows-popup-caption-flash.md 里记录的两个坑:

  1. DWMNCRP_DISABLED
     不要设置这个属性: 关掉 DWM 非客户区渲染后, DefWindowProc 会改用经典方式
     把标题栏画到客户区上。
  2. as i32 as isize
     符号扩展陷阱: 0x8000_0000u32 as i32 as isize 在 64 位下是
     0xFFFF_FFFF_8000_0000, 和 GetWindowLongPtrW 的返回值永远不相等。
     零扩展写法 (u32 as isize) 不受影响。

每条违规打印一行 "文件:行号: 内容" (路径相对仓库根目录, 用 / 分隔), 然后是缩进的说明。
扫描是纯文本的: 注释和字符串里的出现同样算违规 (现有注释都刻意避开了这两个字面量)。
不跟随符号链接。

选项:
  --root <dir>   仓库根目录 (默认: 本脚本所在目录的上一级)
  -h, --help     显示本帮助

退出码: 0 = 通过, 1 = 发现违规, 2 = 用法或环境错误
`;

function fail(message) {
  console.error(`check-win32-guards: ${message}`);
  console.error('用 --help 查看用法。');
  process.exit(2);
}

function parseArgs(argv) {
  let root = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(USAGE);
      process.exit(0);
    } else if (arg === '--root') {
      if (i + 1 >= argv.length) fail('--root 需要一个目录参数');
      root = argv[++i];
    } else if (arg.startsWith('--root=')) {
      root = arg.slice('--root='.length);
      if (root === '') fail('--root 需要一个目录参数');
    } else {
      fail(`未知参数: ${arg}`);
    }
  }
  return { root: root === null ? resolve(dirname(fileURLToPath(import.meta.url)), '..') : resolve(root) };
}

function collectRsFiles(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      collectRsFiles(full, out);
    } else if (entry.isFile() && entry.name.endsWith('.rs')) {
      out.push(full);
    }
  }
  return out;
}

function scanFile(file) {
  const text = readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
  const lines = text.split(/\r\n|\r|\n/);
  const violations = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const rule of RULES) {
      if (rule.pattern.test(line)) {
        violations.push({ line: i + 1, text: line, rule });
      }
    }
    // rustfmt 会把过长的转换链折行（`as i32` 和 `as isize` 各占一行），所以再和下一行
    // 拼起来查一次；两行里任何一行单独已经命中时不重复报告。
    const next = lines[i + 1];
    if (next !== undefined) {
      for (const rule of RULES) {
        if (!rule.pattern.test(line) && !rule.pattern.test(next) && rule.pattern.test(`${line}\n${next}`)) {
          violations.push({ line: i + 2, text: `${line.trimEnd()} ${next.trim()}`, rule });
        }
      }
    }
  }
  return violations;
}

function main() {
  const { root } = parseArgs(process.argv.slice(2));
  const scanDir = join(root, SCAN_DIR);

  let isDir = false;
  try {
    isDir = statSync(scanDir).isDirectory();
  } catch {
    isDir = false;
  }
  if (!isDir) {
    // 找不到扫描目录就报错而不是放行：静默通过的守卫等于没有守卫。
    console.error(`check-win32-guards: 扫描目录不存在: ${scanDir}`);
    process.exit(2);
  }

  const files = collectRsFiles(scanDir).sort();
  if (files.length === 0) {
    console.error(`check-win32-guards: ${scanDir} 下没有找到任何 .rs 文件`);
    process.exit(2);
  }

  const all = [];
  for (const file of files) {
    const rel = relative(root, file).split(sep).join('/');
    for (const violation of scanFile(file)) {
      all.push({ rel, ...violation });
    }
  }

  for (const { rel, line, text, rule } of all) {
    console.log(`${rel}:${line}: ${text}`);
    console.log(`    ^ [${rule.id}] ${rule.why}`);
  }

  if (all.length > 0) {
    const fileCount = new Set(all.map((v) => v.rel)).size;
    console.log(`FAIL: ${all.length} 处违规，涉及 ${fileCount} 个文件（扫描了 ${files.length} 个文件）。`);
    process.exit(1);
  }

  console.log(`OK: 扫描了 ${files.length} 个文件，未发现违规。`);
}

main();
