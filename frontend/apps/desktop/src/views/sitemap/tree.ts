// Kept free of React imports so it's trivially unit-testable and so we
// can swap the renderer later without touching the aggregation logic.

import type { SiteMapNode } from "../../ipc";

export type HostGroupId = string; // "scheme://host:port"

export type PathNode = {
  /// `/`, `/api`, `/api/items`, `/api/items/1` — full path from the host root.
  /// Root node is `/` (even if the user never hit `/` directly — we always
  /// emit it as a grouping parent).
  path: string;
  /// Final segment of `path` (e.g. `items`) — what the UI shows as the label.
  label: string;
  /// Direct children, sorted alphabetically by `label`.
  children: PathNode[];
  /// The backend node for this path, if an exchange was ever observed at
  /// exactly this path. Intermediate grouping nodes (e.g. `/api` when only
  /// `/api/items` was ever hit) have `node: null`.
  node: SiteMapNode | null;
};

export type HostGroup = {
  id: HostGroupId;
  scheme: string;
  host: string;
  port: number;
  /// Aggregate of every exchange under this host — useful for the
  /// collapsed header row.
  totalCount: number;
  /// The single root PathNode (`path: "/"`) whose children are the
  /// top-level path segments under this host.
  root: PathNode;
};

/// Group by origin, then build a prefix tree per origin.
export function buildTree(nodes: SiteMapNode[]): HostGroup[] {
  const byHost = new Map<HostGroupId, SiteMapNode[]>();
  for (const n of nodes) {
    const id = `${n.scheme}://${n.host}:${n.port}`;
    const arr = byHost.get(id);
    if (arr) arr.push(n);
    else byHost.set(id, [n]);
  }

  const groups: HostGroup[] = [];
  for (const [id, hostNodes] of byHost) {
    const first = hostNodes[0];
    const root = buildPathTree(hostNodes);
    const totalCount = hostNodes.reduce((acc, n) => acc + n.count, 0);
    groups.push({
      id,
      scheme: first.scheme,
      host: first.host,
      port: first.port,
      totalCount,
      root,
    });
  }
  groups.sort((a, b) => a.host.localeCompare(b.host) || a.port - b.port);
  return groups;
}

/// Build the path-segment tree for a single host. Every unique prefix of
/// every observed path becomes a node; a leaf without an observed
/// exchange at exactly its path has `node === null` (a "grouping node").
///
/// Empty segments count: `/api/` is a different endpoint from `/api`, and
/// becomes its child labelled `/`.
function buildPathTree(nodes: SiteMapNode[]): PathNode {
  const root: PathNode = { path: "/", label: "/", children: [], node: null };
  const byPath = new Map<string, PathNode>();
  byPath.set("/", root);

  for (const n of nodes) {
    const path = n.path.startsWith("/") ? n.path : `/${n.path}`;
    let parent = root;
    let accum = "";
    for (const seg of path.slice(1).split("/")) {
      accum += `/${seg}`;
      let child = byPath.get(accum);
      if (!child) {
        child = { path: accum, label: seg || "/", children: [], node: null };
        parent.children.push(child);
        byPath.set(accum, child);
      }
      parent = child;
    }
    parent.node = n;
  }

  sortChildrenRecursively(root);
  return root;
}

function sortChildrenRecursively(n: PathNode) {
  n.children.sort((a, b) => a.label.localeCompare(b.label));
  for (const c of n.children) sortChildrenRecursively(c);
}

/// Walk every path-tree node and test it against `predicate`. Returns
/// the subset of groups whose trees still have something to show after
/// filtering; a group with no surviving nodes is dropped entirely.
///
/// Intermediate grouping nodes survive only if at least one descendant
/// matches.
export function filterTree(
  groups: HostGroup[],
  predicate: (node: PathNode, host: string) => boolean,
): HostGroup[] {
  const out: HostGroup[] = [];
  for (const g of groups) {
    const prunedRoot = pruneNode(g.root, g.host, predicate);
    if (prunedRoot) {
      out.push({ ...g, root: prunedRoot });
    }
  }
  return out;
}

function pruneNode(
  node: PathNode,
  host: string,
  predicate: (node: PathNode, host: string) => boolean,
): PathNode | null {
  const filteredChildren = node.children
    .map((c) => pruneNode(c, host, predicate))
    .filter((c): c is PathNode => c != null);
  const selfMatches = predicate(node, host);
  if (!selfMatches && filteredChildren.length === 0) return null;
  return { ...node, children: filteredChildren };
}

/// One row on screen: an origin header, or a path below it.
export type TreeRow = {
  key: string;
  /// Key of the row this one is nested under.
  parent: string | null;
  level: number;
  expandable: boolean;
  open: boolean;
  group: HostGroup;
  /// Null for the origin header.
  path: PathNode | null;
};

/// The visible rows in display order. `toggled` holds the keys whose open
/// state differs from the default, which shows the first two path levels.
export function visibleRows(groups: HostGroup[], toggled: ReadonlySet<string>): TreeRow[] {
  const rows: TreeRow[] = [];
  function add(
    group: HostGroup,
    path: PathNode | null,
    children: PathNode[],
    parent: string | null,
    level: number,
  ) {
    const key = path ? `${group.id} ${path.path}` : group.id;
    const open = level <= 3 !== toggled.has(key);
    rows.push({ key, parent, level, expandable: children.length > 0, open, group, path });
    if (open) for (const c of children) add(group, c, c.children, key, level + 1);
  }
  for (const g of groups) add(g, null, [g.root], null, 1);
  return rows;
}

/// Worst (highest) status code seen in this node's observed exchanges,
/// used for colouring the row.
export function worstStatus(n: SiteMapNode | null): number | null {
  if (!n || n.status_codes.length === 0) return null;
  return Math.max(...n.status_codes);
}
