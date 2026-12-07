import artwork from './lucide-icons.json';
export const groupIcons = Object.keys(artwork);
export function glyph(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox','0 0 24 24');
  svg.setAttribute('class','ui-glyph');
  svg.setAttribute('aria-hidden','true');
  svg.innerHTML = artwork[Object.hasOwn(artwork,name) ? name : 'folder'];
  return svg;
}
