// The products the robot reads: `products.json`, checked before use.

import { readFileSync } from 'node:fs';
import { PRODUCT_KEY } from './feed.mjs';
import { sourceOf } from './sources.mjs';
import { numbersOf } from './versions.mjs';

export function readProducts(file = new URL('../products.json', import.meta.url)) {
  const products = JSON.parse(readFileSync(file, 'utf8'));
  for (const [key, product] of Object.entries(products)) {
    const problem = problemOf(key, product);
    if (problem) throw new Error(`products.json, ${key}: ${problem}`);
  }
  return products;
}

function problemOf(key, product) {
  if (!PRODUCT_KEY.test(key)) return 'the key is not valid';
  if (product.advisories) return product.cve_names.length ? sourceOf(product).problem(product) : 'no name ties it to the CVE records';
  if (!product.stable_tag.startsWith('^') || !product.stable_tag.endsWith('$')) return 'stable_tag must hold the whole tag, from ^ to $';
  if (!product.branches.length || !product.branches.every(numbersOf)) return 'a branch is not made of numbers';
  if (!product.cve_names.length && !product.cpe_products.length) return 'no name ties it to the CVE records';
  return sourceOf(product).problem(product);
}
