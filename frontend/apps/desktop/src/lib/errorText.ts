/** The message to show for a caught error. Backend errors arrive as strings;
 *  `String(error)` would prefix the others with "Error: ". */
export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
