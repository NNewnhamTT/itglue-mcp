/**
 * MCP tool annotations (spec 2025-06-18) for every tool, from one table.
 *
 * Each tool has a class and a human-readable title:
 *   read      readOnlyHint: true,  idempotentHint: true
 *   additive  readOnlyHint: false, destructiveHint: false  (create, add, upload)
 *   modify    readOnlyHint: false, destructiveHint: true   (update, delete, archive,
 *             unarchive, publish: anything that changes or removes existing data)
 *
 * `openWorldHint` is deliberately not set.
 *
 * `annotateTool` is applied to each entry of the `tools/list` result in
 * hardening.ts, so it covers every tool the server lists, whatever the wrappers.
 * It sets the tool's top-level `title` and its `annotations`. Annotations a
 * tool sets itself are kept, except `openWorldHint` (dropped) and any
 * `readOnlyHint` / `destructiveHint` that contradict the class (the table wins).
 *
 * A tool missing from the table gets the cautious default (modify) and a title
 * made from its name, and the test in `__tests__/tool-annotations.test.ts`
 * fails, so a new tool must be classified on purpose.
 *
 * This module is side-effect free.
 */

export type AnnotationClass = "read" | "additive" | "modify";

interface ToolLike {
  name: string;
  title?: string;
  annotations?: Record<string, unknown>;
}

// [tool name, class, title]
const TABLE: ReadonlyArray<readonly [string, AnnotationClass, string]> = [
  // Read-only
  ["search_organizations", "read", "Search organizations"],
  ["get_organization", "read", "Get organization"],
  ["search_configurations", "read", "Search configurations"],
  ["get_configuration", "read", "Get configuration"],
  ["search_locations", "read", "Search locations"],
  ["get_location", "read", "Get location"],
  ["search_documents", "read", "Search documents"],
  ["get_document", "read", "Get document"],
  ["list_document_folders", "read", "List document folders"],
  ["list_document_sections", "read", "List document sections"],
  ["list_attachments", "read", "List attachments"],
  ["list_flexible_asset_types", "read", "List flexible asset types"],
  ["search_flexible_assets", "read", "Search flexible assets"],
  ["search_user_metrics", "read", "Search user metrics"],
  ["itglue_health_check", "read", "IT Glue health check"],

  // Additive writes
  ["create_location", "additive", "Create location"],
  ["create_document", "additive", "Create document"],
  ["create_document_section", "additive", "Create document section"],
  ["create_attachment", "additive", "Create attachment"],

  // Overwriting or removing writes
  ["update_location", "modify", "Update location"],
  ["update_document", "modify", "Update document"],
  ["delete_document", "modify", "Delete document"],
  ["update_document_section", "modify", "Update document section"],
  ["delete_document_section", "modify", "Delete document section"],
  ["publish_document", "modify", "Publish document"],
  ["archive_document", "modify", "Archive document"],
  ["unarchive_document", "modify", "Unarchive document"],
  ["archive_configuration", "modify", "Archive configuration"],
  ["unarchive_configuration", "modify", "Unarchive configuration"],
];

export const TOOL_CLASSES: ReadonlyMap<string, { class: AnnotationClass; title: string }> = new Map(
  TABLE.map(([name, cls, title]) => [name, { class: cls, title }]),
);

function titleFromName(name: string): string {
  const words = name.split("_").join(" ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** Return the tool with `title` and `annotations` set. An unknown tool is treated as a modifying write. */
export function annotateTool<T extends ToolLike>(tool: T): T {
  const entry = TOOL_CLASSES.get(tool.name);
  const tableTitle = entry?.title ?? titleFromName(tool.name);
  const existing = { ...(tool.annotations ?? {}) };
  delete existing.openWorldHint;

  const hints =
    entry?.class === "read"
      ? { readOnlyHint: true, idempotentHint: true }
      : entry?.class === "additive"
        ? { readOnlyHint: false, destructiveHint: false }
        : { readOnlyHint: false, destructiveHint: true };

  const title = (typeof existing.title === "string" && existing.title) || tool.title || tableTitle;
  // Table wins on the class-defining hints; other explicit hints (idempotentHint) are kept.
  const annotations = { ...hints, ...existing, ...pick(hints, ["readOnlyHint", "destructiveHint"]), title };
  return { ...tool, title, annotations };
}

function pick(obj: Record<string, unknown>, keys: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of keys) if (k in obj) out[k] = obj[k];
  return out;
}
