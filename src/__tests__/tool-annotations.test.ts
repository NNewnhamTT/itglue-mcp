/**
 * Every tool lists a title and read/write hints, with and without the PII and
 * guard wrappers. A tool missing from the table in tool-annotations.ts fails
 * here, so a new tool has to be classified.
 */

import { describe, it, expect, afterEach, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer } from "../mcp-server.js";
import { TOOL_CLASSES } from "../tool-annotations.js";

type ListedTool = {
  name: string;
  title?: string;
  annotations?: {
    title?: string;
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
};

async function listTools(): Promise<ListedTool[]> {
  const server = createMcpServer({ apiKey: "test-api-key" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0" });
  await Promise.all([server.connect(b), client.connect(a)]);
  const res = await client.listTools();
  return res.tools as ListedTool[];
}

afterEach(() => {
  vi.unstubAllEnvs();
});

function checkAll(tools: ListedTool[]): void {
  expect(tools.length).toBeGreaterThan(20);
  for (const tool of tools) {
    const entry = TOOL_CLASSES.get(tool.name);
    expect(entry, `${tool.name} is missing from the table in src/tool-annotations.ts`).toBeDefined();
    expect(typeof tool.title, `${tool.name} title`).toBe("string");
    expect(tool.title!.length, `${tool.name} title`).toBeGreaterThan(0);
    expect(tool.annotations?.title, `${tool.name} annotations.title`).toBe(tool.title);
    expect(typeof tool.annotations?.readOnlyHint, `${tool.name} readOnlyHint`).toBe("boolean");
    expect(tool.annotations?.openWorldHint, `${tool.name} openWorldHint`).toBeUndefined();

    if (entry!.class === "read") {
      expect(tool.annotations?.readOnlyHint, tool.name).toBe(true);
      expect(tool.annotations?.idempotentHint, tool.name).toBe(true);
    } else {
      expect(tool.annotations?.readOnlyHint, tool.name).toBe(false);
      expect(typeof tool.annotations?.destructiveHint, `${tool.name} destructiveHint`).toBe("boolean");
      expect(tool.annotations?.destructiveHint, tool.name).toBe(entry!.class === "modify");
    }
  }
  // The table has no stale names.
  const listed = new Set(tools.map((t) => t.name));
  for (const name of TOOL_CLASSES.keys()) expect(listed.has(name), `${name} in table but not listed`).toBe(true);
}

describe("tool annotations", () => {
  it("every tool has a title and read/write hints", async () => {
    checkAll(await listTools());
  });

  it("survives the PII and guard wrappers", async () => {
    vi.stubEnv("PII_MODE", "on");
    vi.stubEnv("PII_KEY", "e2e-test-key-not-a-secret");
    vi.stubEnv("MCP_AUDIT", "on");
    vi.stubEnv("MCP_POLICY", "admin");
    checkAll(await listTools());
  });

  it("classifies known tools", async () => {
    const byName = Object.fromEntries((await listTools()).map((t) => [t.name, t.annotations]));
    expect(byName.search_organizations).toMatchObject({ readOnlyHint: true, idempotentHint: true });
    expect(byName.itglue_health_check).toMatchObject({ readOnlyHint: true });
    expect(byName.create_document).toMatchObject({ readOnlyHint: false, destructiveHint: false });
    expect(byName.create_attachment).toMatchObject({ readOnlyHint: false, destructiveHint: false });
    expect(byName.update_document).toMatchObject({ readOnlyHint: false, destructiveHint: true });
    expect(byName.publish_document).toMatchObject({ readOnlyHint: false, destructiveHint: true });
    expect(byName.archive_configuration).toMatchObject({ readOnlyHint: false, destructiveHint: true });
    expect(byName.delete_document).toMatchObject({ readOnlyHint: false, destructiveHint: true });
  });

  it("does not list the removed password tools", async () => {
    const names = (await listTools()).map((t) => t.name);
    expect(names).not.toContain("get_password");
    expect(names).not.toContain("search_passwords");
  });
});
