import { registerHooks, createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { existsSync } from 'node:fs';

export const PIN = '80d10197b95c3af62b9f9c9190c184463918d67b';
const root = new URL('../upstream/', import.meta.url);
const actual = execFileSync('git',['-C',fileURLToPath(root),'rev-parse','HEAD'],{encoding:'utf8'}).trim();
if (actual !== PIN) throw new Error('unexpected Antseed revision: '+actual);
const source = {
  '@antseed/fingerprints':'packages/fingerprints/src/index.ts',
  '@antseed/api-adapter':'packages/api-adapter/src/mp4.ts',
};
const require = createRequire(import.meta.url);
registerHooks({ resolve(specifier, ctx, next) {
  if (specifier === '@antseed/node') return next(new URL('./node-lite.mjs',import.meta.url).href,ctx);
  if (source[specifier]) return next(new URL(source[specifier],root).href,ctx);
  if (specifier.startsWith('@antseed/protocol/')) {
    return next(new URL('packages/protocol/src/'+specifier.slice('@antseed/protocol/'.length)+'.ts',root).href,ctx);
  }
  if (ctx.parentURL?.startsWith(root.href)) {
    if (specifier.startsWith('.') && specifier.endsWith('.js')) {
      const target = new URL(specifier.slice(0,-3)+'.ts',ctx.parentURL);
      if (existsSync(fileURLToPath(target))) return next(target.href,ctx);
    }
    if (['ethers','@noble/hashes/sha3','hash-wasm'].includes(specifier)) {
      return next(pathToFileURL(require.resolve(specifier)).href,ctx);
    }
  }
  return next(specifier,ctx);
}});
export const upstream = (path) => import(new URL(path,root));
