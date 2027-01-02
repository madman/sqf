// Only facts from the captured inventory. The host interprets absent paths.
export function scan(entries, component) {
  return entries.filter(e => e.kind === 'file' && e.sha256 !== null && e.path.startsWith(component + '/'))
    .map(({path,sha256,size}) => ({path,sha256,size}))
}
