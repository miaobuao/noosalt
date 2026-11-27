import { HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import type { Extension } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { tags as t } from "@lezer/highlight";

export function createEditorBaseTheme(fontSize: number): Extension {
  return EditorView.theme({
    "&": {
      height: "100%",
      width: "100%",
      backgroundColor: "var(--ui-surface)",
      color: "var(--ui-ink)",
      fontSize: `${fontSize}px`,
      fontFamily: "var(--ui-font-mono)",
    },
    "&.cm-focused": {
      outline: "none",
    },
    ".cm-scroller": {
      overflow: "auto",
      fontFamily: "var(--ui-font-mono)",
      lineHeight: "1.62",
      scrollbarWidth: "thin",
      scrollbarColor: "var(--ui-outline-variant) transparent",
    },
    ".cm-content": {
      padding: "14px 0 36px 0",
      caretColor: "var(--ui-primary)",
    },
    ".cm-line": {
      padding: "0 20px 0 12px",
    },
    ".cm-cursor, .cm-dropCursor": {
      borderLeftColor: "var(--ui-primary)",
      borderLeftWidth: "2px",
    },
    ".cm-selectionBackground": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-primary) 18%, transparent)",
    },
    "&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-primary) 26%, transparent)",
    },
    ".cm-selectionMatch": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-primary) 14%, transparent)",
      borderRadius: "2px",
    },
    ".cm-activeLine": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-ink) 3.5%, transparent)",
    },
    ".cm-gutters": {
      backgroundColor: "var(--ui-surface-low)",
      color: "var(--ui-muted)",
      borderRight: "1px solid var(--ui-border)",
      userSelect: "none",
      paddingLeft: "4px",
    },
    ".cm-lineNumbers .cm-gutterElement": {
      minWidth: "3.1em",
      padding: "0 8px 0 6px",
      fontVariantNumeric: "tabular-nums",
      fontSize: "0.88em",
      opacity: "0.78",
    },
    ".cm-activeLineGutter": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-ink) 5%, transparent)",
      color: "var(--ui-ink)",
      fontWeight: "600",
    },
    ".cm-foldGutter .cm-gutterElement": {
      width: "16px",
      padding: "0 3px 0 0",
      display: "flex",
      alignItems: "center",
      justifyContent: "center",
      cursor: "pointer",
      opacity: "0.6",
      transition: "opacity 120ms ease, color 120ms ease",
    },
    ".cm-foldGutter .cm-gutterElement:hover": {
      opacity: "1",
      color: "var(--ui-primary)",
    },
    ".cm-foldPlaceholder": {
      backgroundColor: "var(--ui-surface-container)",
      border: "1px solid var(--ui-border)",
      color: "var(--ui-muted)",
      borderRadius: "4px",
      padding: "0 5px",
      margin: "0 3px",
      fontSize: "0.85em",
    },
    ".cm-matchingBracket": {
      backgroundColor:
        "color-mix(in srgb, var(--ui-primary) 20%, transparent)",
      outline:
        "1px solid color-mix(in srgb, var(--ui-primary) 45%, transparent)",
      borderRadius: "2px",
    },
    ".cm-nonmatchingBracket": {
      backgroundColor: "var(--ui-error-container)",
      color: "var(--ui-on-error-container)",
      borderRadius: "2px",
    },
    ".cm-searchMatch": {
      backgroundColor: "rgba(245, 158, 11, 0.24)",
      outline: "1px solid rgba(245, 158, 11, 0.55)",
      borderRadius: "2px",
    },
    ".cm-searchMatch.cm-searchMatch-selected": {
      backgroundColor: "rgba(245, 158, 11, 0.52)",
      outline: "1px solid rgba(217, 119, 6, 0.9)",
    },
    ".cm-placeholder": {
      color: "var(--ui-muted)",
      fontStyle: "normal",
      opacity: "0.72",
    },
    ".cm-panels": {
      backgroundColor: "var(--ui-surface-low)",
      color: "var(--ui-ink)",
      borderColor: "var(--ui-border)",
    },
    ".cm-tooltip": {
      backgroundColor: "var(--ui-surface-high)",
      color: "var(--ui-ink)",
      border: "1px solid var(--ui-border)",
      borderRadius: "var(--ui-radius-xs)",
      boxShadow: "0 8px 24px rgba(0, 0, 0, 0.16)",
    },
  });
}

export const lightHighlight = HighlightStyle.define([
  { tag: [t.comment, t.lineComment, t.blockComment, t.docComment], color: "#6b7280", fontStyle: "italic" },
  { tag: [t.keyword, t.controlKeyword, t.operatorKeyword, t.moduleKeyword, t.definitionKeyword], color: "#4f46e5", fontWeight: "500" },
  { tag: [t.string, t.special(t.string), t.regexp], color: "#0f766e" },
  { tag: [t.number, t.integer, t.float, t.bool, t.null, t.atom], color: "#b45309" },
  { tag: [t.variableName, t.propertyName], color: "#1e293b" },
  { tag: [t.definition(t.variableName), t.function(t.variableName), t.function(t.propertyName)], color: "#1d4ed8" },
  { tag: [t.typeName, t.className, t.namespace, t.macroName], color: "#7c3aed" },
  { tag: [t.tagName, t.attributeName], color: "#be123c" },
  { tag: [t.operator, t.punctuation, t.bracket, t.separator], color: "#475569" },
  { tag: [t.meta, t.annotation, t.processingInstruction], color: "#6d28d9" },
  { tag: t.heading, color: "#1e3a8a", fontWeight: "700" },
  { tag: t.strong, fontWeight: "700" },
  { tag: t.emphasis, fontStyle: "italic" },
  { tag: t.strikethrough, textDecoration: "line-through" },
  { tag: t.link, color: "#2563eb", textDecoration: "underline" },
  { tag: t.invalid, color: "#ba1a1a", textDecoration: "underline wavy" },
]);

export const darkHighlight = HighlightStyle.define([
  { tag: [t.comment, t.lineComment, t.blockComment, t.docComment], color: "#8b92a6", fontStyle: "italic" },
  { tag: [t.keyword, t.controlKeyword, t.operatorKeyword, t.moduleKeyword, t.definitionKeyword], color: "#a5b4fc", fontWeight: "500" },
  { tag: [t.string, t.special(t.string), t.regexp], color: "#6ee7b7" },
  { tag: [t.number, t.integer, t.float, t.bool, t.null, t.atom], color: "#fbbf24" },
  { tag: [t.variableName, t.propertyName], color: "#e4e2ea" },
  { tag: [t.definition(t.variableName), t.function(t.variableName), t.function(t.propertyName)], color: "#7dd3fc" },
  { tag: [t.typeName, t.className, t.namespace, t.macroName], color: "#d8b4fe" },
  { tag: [t.tagName, t.attributeName], color: "#fda4af" },
  { tag: [t.operator, t.punctuation, t.bracket, t.separator], color: "#a2a3b2" },
  { tag: [t.meta, t.annotation, t.processingInstruction], color: "#c4b5fd" },
  { tag: t.heading, color: "#93c5fd", fontWeight: "700" },
  { tag: t.strong, fontWeight: "700" },
  { tag: t.emphasis, fontStyle: "italic" },
  { tag: t.strikethrough, textDecoration: "line-through" },
  { tag: t.link, color: "#93c5fd", textDecoration: "underline" },
  { tag: t.invalid, color: "#ffb4ab", textDecoration: "underline wavy" },
]);

export function createSyntaxHighlightExtension(isDark: boolean): Extension {
  return [
    EditorView.theme({}, { dark: isDark }),
    syntaxHighlighting(isDark ? darkHighlight : lightHighlight),
  ];
}
