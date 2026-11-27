import { For, createMemo } from "solid-js";
import { cn } from "@spacekernel/ui";

export interface BreadcrumbsProps {
  spaceRoot: string;
  cwd: string;
  rootLabel: string;
  ariaLabel: string;
  canWrite?: boolean;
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
  const crumbs = createMemo(() => {
    const rel =
      props.cwd === props.spaceRoot
        ? ""
        : props.cwd.slice(props.spaceRoot.length).replace(/^\/+/, "");
    const segs = rel ? rel.split("/") : [];
    const items: Array<{ label: string; path: string; current: boolean }> = [
      {
        label: props.rootLabel,
        path: props.spaceRoot,
        current: segs.length === 0,
      },
    ];
    let acc = props.spaceRoot;
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i];
      if (!seg) continue;
      acc = joinPath(acc, seg);
      items.push({
        label: seg,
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
        {(c, idx) => (
          <>
            {idx() > 0 && (
              <span class="shrink-0 text-[0.75rem] text-ui-muted opacity-60">›</span>
            )}
            <button
              type="button"
              class={cn(
                "shrink-0 rounded-ui-xs border-0 bg-transparent px-1.5 py-[5px] font-[inherit] text-[0.875rem] whitespace-nowrap",
                c.current
                  ? "cursor-default font-semibold text-ui-ink"
                  : "cursor-pointer font-medium text-ui-muted hover:bg-ui-surface-container hover:text-ui-ink",
                !c.current &&
                  props.dropTargetPath === c.path &&
                  "bg-ui-primary-container text-ui-on-primary-container shadow-[inset_0_0_0_1.5px_var(--ui-primary)]",
              )}
              onClick={() => {
                if (!c.current) props.onNavigate(c.path);
              }}
              onDragOver={(e) => {
                if (c.current || !props.canWrite) return;
                props.onCrumbDragOver?.(e, c.path, c.label);
              }}
              onDragLeave={(e) => {
                if (c.current || !props.canWrite) return;
                const rel = e.relatedTarget as Node | null;
                if (rel && e.currentTarget.contains(rel)) return;
                props.onCrumbDragLeave?.(e, c.path);
              }}
              onDrop={(e) => {
                if (c.current || !props.canWrite) return;
                props.onCrumbDrop?.(e, c.path, c.label);
              }}
            >
              {c.label}
            </button>
          </>
        )}
      </For>
    </nav>
  );
}
