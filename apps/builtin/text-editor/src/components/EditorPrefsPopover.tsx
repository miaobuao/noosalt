import { Show } from "solid-js";
import {
  NsPopover,
  NsPopoverContent,
  NsPopoverTrigger,
  NsSwitch,
  SlidersIcon,
  cn,
} from "@spacekernel/ui";
import type { TextEditorDict } from "../locales";
import {
  MAX_FONT_SIZE,
  MIN_FONT_SIZE,
  type TextEditorPrefs,
} from "../storage/localPrefs";

export interface EditorPrefsPopoverProps {
  open: boolean;
  prefs: TextEditorPrefs;
  canWrite: boolean;
  hasTarget: boolean;
  dict: TextEditorDict;
  onUpdate: (patch: Partial<TextEditorPrefs>) => void;
  onSaveAs: () => void;
  onOpenChange: (open: boolean) => void;
}

const STEP_BTN_CLASS =
  "h-6 min-w-[26px] cursor-pointer rounded-[6px] border-0 bg-transparent px-2 text-[0.75rem] font-semibold text-ui-muted transition hover:not-disabled:bg-ui-surface-low hover:not-disabled:text-ui-ink disabled:cursor-not-allowed disabled:opacity-40";
const SEG_BTN_CLASS =
  "h-6 min-w-[26px] cursor-pointer rounded-[6px] border-0 px-2 text-[0.75rem] font-semibold transition";

export function EditorPrefsPopover(props: EditorPrefsPopoverProps) {
  return (
    <NsPopover
      open={props.open}
      onOpenChange={props.onOpenChange}
      placement="bottom-end"
      gutter={6}
    >
      <NsPopoverTrigger
        type="button"
        class={cn(
          "inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-ui-pill transition duration-140 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ui-primary",
          props.open
            ? "bg-ui-secondary-container text-ui-on-secondary-container"
            : "bg-transparent text-ui-muted hover:bg-ui-surface-high hover:text-ui-ink",
        )}
        title={props.dict.prefsTitle}
        aria-label={props.dict.prefsTitle}
      >
        <SlidersIcon size={15} strokeWidth={2} />
      </NsPopoverTrigger>
      <NsPopoverContent
        aria-label={props.dict.prefsTitle}
        class="z-40 flex w-[min(248px,calc(100vw-16px))] flex-col gap-2 rounded-ui-md border border-ui-border bg-ui-surface-high p-2.5 text-ui-ink shadow-[0_10px_28px_rgba(0,0,0,0.2)]"
      >
        <div class="flex min-h-7 items-center justify-between gap-2 px-1">
          <span class="text-[0.7813rem] font-medium text-ui-ink">
            {props.dict.prefsFontSize}
          </span>
          <div class="inline-flex items-center gap-0.5 rounded-ui-xs border border-ui-border bg-ui-surface-container p-0.5">
            <button
              type="button"
              class={STEP_BTN_CLASS}
              title={props.dict.prefsDecreaseFont}
              aria-label={props.dict.prefsDecreaseFont}
              disabled={props.prefs.fontSize <= MIN_FONT_SIZE}
              onClick={() =>
                props.onUpdate({ fontSize: props.prefs.fontSize - 1 })
              }
            >
              −
            </button>
            <span class="ns-mono min-w-[38px] text-center text-[0.7188rem] text-ui-ink">
              {props.prefs.fontSize}px
            </span>
            <button
              type="button"
              class={STEP_BTN_CLASS}
              title={props.dict.prefsIncreaseFont}
              aria-label={props.dict.prefsIncreaseFont}
              disabled={props.prefs.fontSize >= MAX_FONT_SIZE}
              onClick={() =>
                props.onUpdate({ fontSize: props.prefs.fontSize + 1 })
              }
            >
              +
            </button>
          </div>
        </div>

        <div class="flex min-h-7 items-center justify-between gap-2 px-1">
          <span class="text-[0.7813rem] font-medium text-ui-ink">
            {props.dict.prefsIndentStyle}
          </span>
          <div class="inline-flex items-center gap-0.5 rounded-ui-xs border border-ui-border bg-ui-surface-container p-0.5">
            <button
              type="button"
              class={cn(
                SEG_BTN_CLASS,
                !props.prefs.indentWithTabs
                  ? "bg-ui-secondary-container text-ui-on-secondary-container"
                  : "bg-transparent text-ui-muted hover:bg-ui-surface-low hover:text-ui-ink",
              )}
              onClick={() => props.onUpdate({ indentWithTabs: false })}
            >
              {props.dict.prefsSpaces}
            </button>
            <button
              type="button"
              class={cn(
                SEG_BTN_CLASS,
                props.prefs.indentWithTabs
                  ? "bg-ui-secondary-container text-ui-on-secondary-container"
                  : "bg-transparent text-ui-muted hover:bg-ui-surface-low hover:text-ui-ink",
              )}
              onClick={() => props.onUpdate({ indentWithTabs: true })}
            >
              {props.dict.prefsTabs}
            </button>
          </div>
        </div>

        <div class="flex min-h-7 items-center justify-between gap-2 px-1">
          <span class="text-[0.7813rem] font-medium text-ui-ink">
            {props.dict.prefsTabWidth}
          </span>
          <div class="inline-flex items-center gap-0.5 rounded-ui-xs border border-ui-border bg-ui-surface-container p-0.5">
            <button
              type="button"
              class={cn(
                SEG_BTN_CLASS,
                props.prefs.tabSize === 2
                  ? "bg-ui-secondary-container text-ui-on-secondary-container"
                  : "bg-transparent text-ui-muted hover:bg-ui-surface-low hover:text-ui-ink",
              )}
              onClick={() => props.onUpdate({ tabSize: 2 })}
            >
              2
            </button>
            <button
              type="button"
              class={cn(
                SEG_BTN_CLASS,
                props.prefs.tabSize === 4
                  ? "bg-ui-secondary-container text-ui-on-secondary-container"
                  : "bg-transparent text-ui-muted hover:bg-ui-surface-low hover:text-ui-ink",
              )}
              onClick={() => props.onUpdate({ tabSize: 4 })}
            >
              4
            </button>
          </div>
        </div>

        <div class="my-0.5 h-px bg-ui-border" />

        <NsSwitch
          checked={props.prefs.wordWrap}
          onChange={(checked) => props.onUpdate({ wordWrap: checked })}
          label={props.dict.prefsWordWrap}
          class="min-h-7 w-full justify-between rounded-ui-xs px-1 py-0.5 hover:bg-ui-surface-container"
        />

        <NsSwitch
          checked={props.prefs.showLineNumbers}
          onChange={(checked) => props.onUpdate({ showLineNumbers: checked })}
          label={props.dict.prefsLineNumbers}
          class="min-h-7 w-full justify-between rounded-ui-xs px-1 py-0.5 hover:bg-ui-surface-container"
        />

        <NsSwitch
          checked={props.prefs.highlightActiveLine}
          onChange={(checked) =>
            props.onUpdate({ highlightActiveLine: checked })
          }
          label={props.dict.prefsActiveLine}
          class="min-h-7 w-full justify-between rounded-ui-xs px-1 py-0.5 hover:bg-ui-surface-container"
        />

        <Show when={props.canWrite && props.hasTarget}>
          <div class="my-0.5 h-px bg-ui-border" />
          <button
            type="button"
            class="h-8 w-full cursor-pointer rounded-ui-xs border-0 bg-transparent px-2 text-left text-[0.7813rem] font-semibold text-ui-ink transition hover:bg-ui-surface-container"
            onClick={() => {
              props.onOpenChange(false);
              props.onSaveAs();
            }}
          >
            {props.dict.saveAs}
          </button>
        </Show>
      </NsPopoverContent>
    </NsPopover>
  );
}
