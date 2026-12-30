// The version a tag names, by the pattern `products.json` gives.

export const PRE_RELEASE = /[-._]?(?:rc|beta|alpha|preview|pre|dev|m)[-._]?\d*(?:\.\d+)*$/i;

/** The stable version a tag names, as numbers and dots, or null. */
export function versionOfTag(product, tag) {
  const match = new RegExp(product.stable_tag).exec(tag);
  return match ? match[1].replaceAll('_', '.') : null;
}

/** Whether a tag names a stable version, or a pre-release of one. */
export const namesVersion = (product, tag) => (versionOfTag(product, tag) ?? versionOfTag(product, tag.replace(PRE_RELEASE, ''))) !== null;
