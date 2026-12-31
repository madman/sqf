/**
 * Minimal typed access to Node's built-in WebAssembly runtime without widening
 * the repository's tsconfig.json `lib` beyond ES2023.
 */

export interface WasmImportDescriptor {
  readonly module: string;
  readonly name: string;
  readonly kind: "function" | "table" | "memory" | "global";
}

export interface WasmExportDescriptor {
  readonly name: string;
  readonly kind: "function" | "table" | "memory" | "global";
}

export interface WasmMemoryLike {
  readonly buffer: ArrayBufferLike;
}

export interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}

export type WasmModuleLike = object;

export interface WasmGlobalLike {
  validate(bytes: Uint8Array): boolean;
  compile(bytes: Uint8Array): Promise<WasmModuleLike>;
  instantiate(mod: WasmModuleLike, imports: Record<string, never>): Promise<WasmInstanceLike>;
  readonly Module: {
    imports(mod: WasmModuleLike): WasmImportDescriptor[];
    exports(mod: WasmModuleLike): WasmExportDescriptor[];
  };
  readonly Memory: new (...args: never[]) => WasmMemoryLike;
}

export function getWasmRuntime(): WasmGlobalLike {
  const g = globalThis as unknown as { WebAssembly?: WasmGlobalLike };
  if (!g.WebAssembly) {
    throw new Error("WebAssembly runtime is unavailable in this Node environment");
  }
  return g.WebAssembly;
}
