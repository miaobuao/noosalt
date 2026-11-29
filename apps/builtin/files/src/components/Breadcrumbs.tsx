import { For, createMemo } from "solid-js";
import type { SpaceStatusSummary } from "@spacekernel/sdk";
import { cn } from "@spacekernel/ui";

export interface BreadcrumbsProps {
  cwd: string;
  spaces: readonly SpaceStatusSummary[];
  systemRootLabel: string;
  ariaLabel: string;
  canDropToPath?: (path: string) => boolean;
  dropTargetPath?: string | null;
  onNavigate: (targetPath: string) => void;
  onCrumbDragOver?: (e: DragEvent, targetPath: string, label: string) => void;
  onCrumbDragLeave?: (e: DragEvent, targetPath: string) => void;
  onCrumbDrop?: (e: DragEvent, targetPath: string, label: string) => void;
}

function joinPath(base: string, name: string): string {
  return (base === "/" ? "" : base) + "/" + name;
}

export function Breadcrumbs(props: BreadcrumbsProps) {
  const spaceNameByHex = createMemo(() => {
    const map = new Map<string, string>();
    for (const s of props.spaces) {
      map.set(s.spaceHex.toLowerCase(), s.name);
    }
    return map;
  });

  const crumbs = createMemo(() => {
    const cur = props.cwd || "/";
    const segs = cur === "/" ? [] : cur.replace(/^\/+/, "").split("/").filter(Boolean);
    const items: Array<{ label: string; title?: string; path: string; current: boolean }> = [
      {
        label: "/",
        title: props.systemRootLabel,
        path: "/",
        current: segs.length === 0,
      },
    ];
    let acc = "";
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i]!;
      const prevAcc = acc || "/";
      acc = joinPath(acc || "/", seg);
      let label = seg;
      let title: string | undefined;
      if (prevAcc === "/spaces" && /^[0-9a-fA-F]{64}$/.test(seg)) {
        const friendly = spaceNameByHex().get(seg.toLowerCase());
        label = friendly || seg.slice(0, 8);
        title = seg;
      }
      items.push({
        label,
        title,
        path: acc,
        current: i === segs.length - 1,
      });
    }
    return items;
  });

  return (
    <nav
      class="flex min-w-0 flex-1 items-center gap-0.5 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
      id="breadcrumbs"
      aria-label={props.ariaLabel}
    >
      <For each={crumbs()}>
        {(c, idx) => {
          const droppable = () => !c.current && Boolean(props.canDropToPath?.(c.path));
          return (
            <>
              {idx() > 0 && (
                <span class="shrink-0 text-[0.75rem] text-ui-muted opacity-60">›</span>
              )}
              <button
                type="button"
                title={c.title}
                class={cn(
                  "shrink-0 rounded-ui-xs border-0 bg-transparent px-1.5 py-[5px] font-[inherit] text-[0.875rem] whitespace-nowrap",
                  c.current
                    ? "cursor-default font-semibold text-ui-ink"
                    : "cursor-pointer font-medium text-ui-muted hover:bg-ui-surface-container hover:text-ui-ink",
                  droppable() &&
                    props.dropTargetPath === c.path &&
                    "bg-ui-primary-container text-ui-on-primary-container shadow-[inset_0_0_0_1.5px_var(--ui-primary)]",
                )}
                onClick={() => {
                  if (!c.current) props.onNavigate(c.path);
                }}
                onDragOver={(e) => {
                  if (!droppable()) return;
                  props.onCrumbDragOver?.(e, c.path, c.label);
                }}
                onDragLeave={(e) => {
                  if (!droppable()) return;
                  const rel = e.relatedTarget as Node | null;
                  if (rel && e.currentTarget.contains(rel)) return;
                  props.onCrumbDragLeave?.(e, c.path);
                }}
                onDrop={(e) => {
                  if (!droppable()) return;
                  props.onCrumbDrop?.(e, c.path, c.label);
                }}
              >
                {c.label}
              </button>
            </>
          );
        }}
      </For>
    </nav>
  );
}
