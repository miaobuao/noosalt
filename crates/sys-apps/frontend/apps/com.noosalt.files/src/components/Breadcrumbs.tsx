import { For, createMemo } from "solid-js";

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
    <nav class="crumb-bar" id="breadcrumbs" aria-label={props.ariaLabel}>
      <For each={crumbs()}>
        {(c, idx) => (
          <>
            {idx() > 0 && <span class="crumb-sep">›</span>}
            <button
              type="button"
              class={`crumb-btn${c.current ? " current" : ""}${!c.current && props.dropTargetPath === c.path ? " drop-target" : ""}`}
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
