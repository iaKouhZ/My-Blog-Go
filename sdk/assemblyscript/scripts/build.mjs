// 使用锁定版本的 AssemblyScript 编译器构建示例；产物复制到插件/主题运行目录。
// 签名需由发布维护者使用仓库外私钥另行执行（见 docs/PLUGINS.md），本脚本不接触任何私钥。
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const sdkDir = path.resolve(here, "..");
const repoRoot = path.resolve(sdkDir, "..", "..");
const asc = path.join(sdkDir, "node_modules", "assemblyscript", "bin", "asc.js");

const targets = {
  "hello-world": { initialMemory: 8, destination: "plugins/hello-world-wasm/plugin.wasm" },
  "theme-renderer": { initialMemory: 16, destination: "web/themes/wasm-demo/renderer.wasm" },
};

const requested = process.argv.slice(2);
const names = requested.length > 0 ? requested : Object.keys(targets);
mkdirSync(path.join(sdkDir, "build"), { recursive: true });

for (const name of names) {
  const target = targets[name];
  if (!target) {
    console.error(`unknown target: ${name}`);
    process.exit(2);
  }
  const outFile = path.join(sdkDir, "build", `${name}.wasm`);
  const args = [
    asc,
    path.join("examples", `${name}.ts`),
    "--outFile", outFile,
    // 宿主每次调用都创建全新匿名实例，无需保留 GC；stub 的单调分配显著降低启动开销与体积。
    "--runtime", "stub",
    "--exportStart", "_initialize",
    "--optimize",
    "--noAssert",
    "--initialMemory", String(target.initialMemory),
    "--maximumMemory", "256",
  ];
  const result = spawnSync(process.execPath, args, { cwd: sdkDir, stdio: "inherit" });
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
  const dest = path.join(repoRoot, ...target.destination.split("/"));
  mkdirSync(path.dirname(dest), { recursive: true });
  copyFileSync(outFile, dest);
  console.log(`${name}.wasm -> ${target.destination}`);
}
