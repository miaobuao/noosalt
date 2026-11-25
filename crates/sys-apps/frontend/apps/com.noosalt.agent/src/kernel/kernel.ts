export interface Token<T> {
  readonly id: string;
  readonly _phantom?: T;
}

export function createToken<T>(id: string): Token<T> {
  return { id };
}

export interface PluginInfo {
  id: string;
  name: string;
  version?: string;
}

export interface Plugin {
  readonly id: string;
  readonly name: string;
  readonly version?: string;
  setup(kernel: Kernel): void | (() => void) | Promise<void | (() => void)>;
}

interface InstalledPlugin {
  info: PluginInfo;
  disposers: Array<() => void>;
}

/**
 * Pure dependency-injection & plugin lifecycle microkernel.
 * Holds zero business domain logic.
 */
export class Kernel {
  private readonly services = new Map<string, unknown>();
  private readonly plugins = new Map<string, InstalledPlugin>();
  private readonly pluginStack: string[] = [];
  private readonly disposers: Array<() => void> = [];
  private currentSetupPluginId: string | null = null;
  private disposed = false;

  provide<T>(token: Token<T>, impl: T): () => void {
    this.services.set(token.id, impl);
    const ownerPluginId = this.currentSetupPluginId;
    const release = () => {
      if (this.services.get(token.id) === impl) {
        this.services.delete(token.id);
      }
    };
    if (ownerPluginId) {
      this.plugins.get(ownerPluginId)?.disposers.push(release);
    }
    return release;
  }

  require<T>(token: Token<T>): T {
    if (!this.services.has(token.id)) {
      throw new Error(`Missing required service "${token.id}" in Kernel.`);
    }
    return this.services.get(token.id) as T;
  }

  optional<T>(token: Token<T>): T | undefined {
    return this.services.get(token.id) as T | undefined;
  }

  onDispose(fn: () => void): () => void {
    const ownerPluginId = this.currentSetupPluginId;
    if (ownerPluginId) {
      this.plugins.get(ownerPluginId)?.disposers.push(fn);
    } else {
      this.disposers.push(fn);
    }
    return () => {
      const target = ownerPluginId
        ? this.plugins.get(ownerPluginId)?.disposers
        : this.disposers;
      if (!target) return;
      const idx = target.indexOf(fn);
      if (idx >= 0) target.splice(idx, 1);
    };
  }

  async use(plugin: Plugin): Promise<void> {
    if (this.disposed) {
      throw new Error(`Cannot install plugin "${plugin.id}" on a disposed Kernel.`);
    }
    if (this.plugins.has(plugin.id)) {
      await this.unregister(plugin.id);
    }
    const entry: InstalledPlugin = {
      info: { id: plugin.id, name: plugin.name, version: plugin.version },
      disposers: [],
    };
    this.plugins.set(plugin.id, entry);
    this.pluginStack.push(plugin.id);

    const prevOwner = this.currentSetupPluginId;
    this.currentSetupPluginId = plugin.id;
    try {
      const cleanup = await plugin.setup(this);
      if (typeof cleanup === "function") {
        entry.disposers.push(cleanup);
      }
    } catch (err) {
      this.currentSetupPluginId = prevOwner;
      await this.unregister(plugin.id);
      throw err;
    }
    this.currentSetupPluginId = prevOwner;
  }

  async unregister(pluginId: string): Promise<boolean> {
    const entry = this.plugins.get(pluginId);
    if (!entry) return false;
    this.plugins.delete(pluginId);
    const stackIdx = this.pluginStack.lastIndexOf(pluginId);
    if (stackIdx >= 0) this.pluginStack.splice(stackIdx, 1);
    for (let i = entry.disposers.length - 1; i >= 0; i -= 1) {
      try {
        entry.disposers[i]!();
      } catch {
        // Guard disposer errors during teardown
      }
    }
    return true;
  }

  listPlugins(): PluginInfo[] {
    return this.pluginStack
      .map((id) => this.plugins.get(id)?.info)
      .filter((info): info is PluginInfo => Boolean(info));
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    for (let i = this.pluginStack.length - 1; i >= 0; i -= 1) {
      const id = this.pluginStack[i]!;
      const entry = this.plugins.get(id);
      if (!entry) continue;
      for (let j = entry.disposers.length - 1; j >= 0; j -= 1) {
        try {
          entry.disposers[j]!();
        } catch {
          // Ignore teardown error
        }
      }
    }
    this.plugins.clear();
    this.pluginStack.length = 0;
    for (let i = this.disposers.length - 1; i >= 0; i -= 1) {
      try {
        this.disposers[i]!();
      } catch {
        // Ignore teardown error
      }
    }
    this.disposers.length = 0;
    this.services.clear();
  }
}

export function createKernel(): Kernel {
  return new Kernel();
}
