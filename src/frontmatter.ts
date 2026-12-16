/**
 * YAML frontmatter for handoff forms. Uses js-yaml's FAILSAFE schema so every
 * value is read as a string: a commit SHA like 0123456 or a date like
 * 2027-01-01 must come back exactly as the developer typed it.
 */
import { FAILSAFE_SCHEMA, load } from "js-yaml";

export interface Frontmatter {
  data: Record<string, unknown>;
  body: string;
}

export function splitFrontmatter(text: string): Frontmatter {
  const src = text.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
  if (!src.startsWith("---\n")) {
    throw new Error("missing frontmatter: the file must start with a --- line");
  }
  const end = src.indexOf("\n---", 3);
  const afterFence = end === -1 ? -1 : end + 4;
  if (end === -1 || (src[afterFence] !== undefined && src[afterFence] !== "\n")) {
    throw new Error("frontmatter has no closing --- line");
  }

  const yaml = src.slice(4, end + 1);
  // js-yaml 5 throws on an empty document; a block of blanks and comments has no fields.
  if (yaml.split("\n").every((line) => /^\s*(#.*)?$/.test(line))) {
    return { data: {}, body: src.slice(afterFence + 1) };
  }
  let data: unknown;
  try {
    data = load(yaml, { schema: FAILSAFE_SCHEMA });
  } catch (e) {
    throw new Error(`invalid YAML in frontmatter: ${(e as Error).message.split("\n")[0]}`, { cause: e });
  }
  if (data === undefined || data === null) data = {};
  if (typeof data !== "object" || Array.isArray(data)) {
    throw new Error("frontmatter must be a list of key: value lines");
  }
  return { data: data as Record<string, unknown>, body: src.slice(afterFence + 1) };
}
