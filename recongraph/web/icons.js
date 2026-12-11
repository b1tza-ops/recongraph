/* Simple white line-icons per entity type, drawn as SVG and used as node background images.
   Each entry is the inner SVG markup for a 24x24 viewBox (stroke-based, currentColor = white). */
const ICON_PATHS = {
  Domain: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',          // globe
  IP: '<rect x="3" y="4" width="18" height="7" rx="1"/><rect x="3" y="13" width="18" height="7" rx="1"/><path d="M7 7.5h.01M7 16.5h.01"/>', // server
  URL: '<path d="M10 13a4 4 0 0 0 5.6.6l3-3a4 4 0 0 0-5.6-5.6l-1.7 1.7"/><path d="M14 11a4 4 0 0 0-5.6-.6l-3 3a4 4 0 0 0 5.6 5.6l1.7-1.7"/>', // link
  Email: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',                               // envelope
  ASN: '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7.5 7.5 11 15m6-7.5L13 15"/>', // network
  Netblock: '<rect x="3" y="3" width="8" height="8" rx="1"/><rect x="13" y="3" width="8" height="8" rx="1"/><rect x="3" y="13" width="8" height="8" rx="1"/><rect x="13" y="13" width="8" height="8" rx="1"/>', // grid
  Organization: '<path d="M3 21V7l9-4 9 4v14"/><path d="M9 21v-6h6v6M8 10h.01M12 10h.01M16 10h.01"/>',              // building
  Port: '<path d="M12 3v6m0 0a4 4 0 1 0 0 8 4 4 0 0 0 0-8z"/><path d="M12 17v4"/>',                                 // plug / open port
  Technology: '<path d="m8 6-6 6 6 6M16 6l6 6-6 6M14 4l-4 16"/>',                                                   // code
  Registrar: '<path d="M4 4h16v16H4z"/><path d="M8 8h8M8 12h8M8 16h5"/>',                                           // document
  Location: '<path d="M12 21s7-5.5 7-11a7 7 0 1 0-14 0c0 5.5 7 11 7 11z"/><circle cx="12" cy="10" r="2.5"/>',       // pin
  Certificate: '<circle cx="12" cy="9" r="6"/><path d="M9 14.5 8 21l4-2 4 2-1-6.5"/>',                              // seal / medal
  Repository: '<path d="M4 4v16a1 1 0 0 0 1 1h15V7H6a2 2 0 0 1-2-2 2 2 0 0 1 2-2h14"/>',                            // book
  Hash: '<path d="M9 3 7 21M17 3l-2 18M4 8.5h17M3 15.5h17"/>',                                                    // # (file hash)
  CodeFile: '<path d="M14 3v5h5"/><path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8z"/><path d="m10 13-2 2 2 2m4-4 2 2-2 2"/>', // file with code
};

function iconDataUrl(markup) {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" ` +
    `stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${markup}</svg>`;
  return "data:image/svg+xml;utf8," + encodeURIComponent(svg);
}

// map: type -> data URL (built once)
const ICONS = Object.fromEntries(Object.entries(ICON_PATHS).map(([k, v]) => [k, iconDataUrl(v)]));
