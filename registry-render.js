// registry-render.js: the HTML that registry.html builds from a record, and nothing else.
//
// A record holds attack strings on purpose (script tags, quotes, javascript: addresses),
// and registry.html writes this HTML with innerHTML. So every value that comes from a
// record is passed through esc() here, in text and in attributes alike. The three
// other kinds of value get their own rule:
//   - a class name or a colour comes from a fixed list (sevClass, sevColor, statusClass),
//     never from the record
//   - a link is made only from an https address (httpsUrl), or from an AVE id (idOk)
//   - a number is checked to be one before it is shown or used in a style
// registry.html calls the functions below and builds no HTML of its own from a record;
// scripts/lib/registry-render.test.js checks both, with a hostile record.
//
// Plain script, no dependencies: it sets window.AveRender in the browser and
// module.exports under Node, so the tests can load it.
(function (root, factory) {
  var api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (root) root.AveRender = api;
})(typeof window !== "undefined" ? window : null, function () {
  "use strict";

  var ID = /^AVE-\d{4}-\d{5}$/;
  var ENTITY = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  var SEV_COLOR = { CRITICAL: "#a81f15", HIGH: "#b1490a", MEDIUM: "#8a6608", LOW: "#3f6e48" };
  var NO_COLOR = "#5d6f66";
  var STATUSES = { active: 1, deprecated: 1, merged: 1, rejected: 1, draft: 1 };
  var CHIP_CLASSES = { mcp: 1, atlas: 1 };
  var MUTED = "color:var(--ink-3);font-family:var(--mono);font-size:";

  function own(table, key) { return typeof key === "string" && Object.prototype.hasOwnProperty.call(table, key); }

  // What: HTML-escapes any value, for text and for quoted attributes
  function esc(value) {
    return value === null || value === undefined ? "" : String(value).replace(/[&<>"']/g, function (c) { return ENTITY[c]; });
  }

  // What: an array for a field that should be one
  // Why:  a record with a string, null or object where a list belongs must not stop the page
  function list(value) {
    return Array.isArray(value) ? value : value === null || value === undefined ? [] : [value];
  }

  // What: the value only when it is one of the fixed severities or statuses, else ""
  // Why:  these end up in a class attribute and a style attribute
  function sevClass(severity) { return own(SEV_COLOR, severity) ? severity : ""; }
  function sevColor(severity) { return own(SEV_COLOR, severity) ? SEV_COLOR[severity] : NO_COLOR; }
  function statusClass(status) { return own(STATUSES, status) ? status : ""; }
  function idOk(id) { return typeof id === "string" && ID.test(id); }

  // What: the address when it is an https address with no white space or control character, else null
  function httpsUrl(value) {
    if (typeof value !== "string") return null;
    var url = value.trim();
    return /^https:\/\/[^\s\x00-\x1f\x7f]+$/i.test(url) ? url : null;
  }

  // What: the AIVSS score as a finite number, or null
  function score(r) {
    var a = r && r.aivss;
    var s = a && typeof a.aivss_score === "number" ? a.aivss_score : r && typeof r.aivss_score === "number" ? r.aivss_score : null;
    return s !== null && isFinite(s) ? s : null;
  }
  function scoreText(r) { var s = score(r); return s === null ? "n/a" : s.toFixed(1); }
  function meterWidth(r) { var s = score(r); return s === null ? 0 : Math.max(0, Math.min(100, s * 10)); }

  // What: the part of a date before the T, escaped
  function day(value) { return esc(String(value).split("T")[0]); }

  // What: escaped text in which every https address is a link
  // How:  escape first, then wrap the addresses in the escaped text; an address stops at an
  //       escaped quote or bracket and gives back trailing punctuation
  function linkify(text) {
    return esc(text).replace(/https:\/\/(?:(?!&quot;|&#39;|&lt;|&gt;)\S)+/g, function (match) {
      var trail = /[.,:)\]]+$/.exec(match);
      var url = trail ? match.slice(0, trail.index) : match;
      return '<a href="' + url + '" target="_blank" rel="noopener">' + url + "</a>" + (trail ? trail[0] : "");
    });
  }

  // What: an id as a link to its entry in the registry when it is an AVE id, else as text
  function idLink(id) { return idOk(id) ? '<a href="#' + esc(id) + '">' + esc(id) + "</a>" : esc(id); }

  // What: framework chips; cls is one of two fixed class names
  function chips(items, cls) {
    var l = list(items);
    if (!l.length) return '<span style="' + MUTED + '12px;">none</span>';
    var c = own(CHIP_CLASSES, cls) ? cls : "";
    return l.map(function (x) { return '<span class="chip ' + c + '">' + esc(x) + "</span>"; }).join("");
  }

  // What: the label of a record that left "active"
  function statusBadge(r) {
    return r.status && r.status !== "active" ? '<span class="status-badge ' + statusClass(r.status) + '">' + esc(r.status) + "</span>" : "";
  }

  // What: the notice above a record that is not active
  function statusNotice(r) {
    if (!r.status || r.status === "active") return "";
    var what = r.status === "merged" && r.merged_into
      ? "merged into " + idLink(r.merged_into) + "; use that record instead"
      : r.status === "rejected" ? "rejected: " + (r.rejection_reason ? linkify(r.rejection_reason) : "not a distinct behavioral class")
      : r.status === "deprecated" ? "deprecated: superseded by a better understanding of the same class; see the record history for why"
      : esc(r.status);
    return '<div class="callout gold"><p style="margin:0">This record is ' + what + ". It stays listed and keeps its id; treat it as not active.</p></div>";
  }

  // What: the cells of one table row
  function rowHtml(r) {
    var sc = sevClass(r.severity);
    return '\n      <td class="id" data-label="AVE ID">' + esc(r.ave_id) + "</td>" +
      '\n      <td class="title" data-label="Title / attack class"><span class="cellval">' + esc(r.title) + statusBadge(r) + '<span class="ac">' + esc(r.attack_class) + "</span></span></td>" +
      '\n      <td data-label="Severity"><span class="sev ' + sc + '">' + esc(r.severity) + "</span></td>" +
      '\n      <td class="hide-sm" data-label="AIVSS"><div class="aivss"><span class="num">' + esc(scoreText(r)) + '</span><span class="meter"><i style="width:' + meterWidth(r) + "%;background:" + sevColor(r.severity) + '"></i></span></div></td>' +
      '\n      <td class="hide-sm" data-label="Layer"><span class="layer"><span class="dot"></span>' + esc(r.detection_layer) + "</span></td>";
  }

  // What: one reference as a list item; the source is a link only when it is an https address
  function referenceItem(ref) {
    var r = ref !== null && typeof ref === "object" ? ref : { text: ref };
    var url = httpsUrl(r.url);
    var source = url ? ' &mdash; <a href="' + esc(url) + '" target="_blank" rel="noopener">source</a>'
      : r.url ? " &mdash; " + esc(r.url) : "";
    return '<li><span class="tag">' + esc(r.tag) + "</span><span>" + esc(r.text) + source + "</span></li>";
  }

  // What: the text the "Reference this record" buttons copy; plain text, not HTML
  function citeText(r) {
    return r.ave_id + ": " + r.title + ". Agentic Vulnerability Enumeration (AVE). https://github.com/aveproject/ave/blob/main/records/" + r.ave_id + ".json";
  }
  function apiText(r) { return "curl https://api.aveproject.org/records/" + r.ave_id; }

  // What: the body of the drawer for one record
  function drawerHtml(r) {
    var a = r.aivss !== null && typeof r.aivss === "object" ? r.aivss : {};
    var id = esc(r.ave_id);
    var chain = list(r.derivable_into).length
      ? '<div class="chain">' + list(r.derivable_into).map(function (c) { return '<span class="link">' + esc(c) + "</span>"; }).join('<span class="arr">&rarr;</span>') + "</div>"
      : '<p style="' + MUTED + '13px;">Does not chain into a known toxic flow.</p>';
    var platforms = list(r.affected_platforms).concat(list(r.affected_registries));
    var label = "font-family:var(--mono);font-size:10.5px;color:var(--ink-3);margin-bottom:6px";
    return statusNotice(r) + '\n' +
      '    <div class="prov">\n      <h3>Provenance: where this record comes from</h3>\n      <ul>' + list(r.references).map(referenceItem).join("") + "</ul>\n    </div>\n\n" +
      '    <div class="block"><h3>Behavioral fingerprint</h3>\n      <div class="fingerprint">' + esc(r.behavioral_fingerprint) + "</div>\n    </div>\n\n" +
      '    <div class="block"><h3>Description</h3><p>' + esc(r.description) + "</p></div>\n\n" +
      '    <div class="block">\n      <div class="grid2">\n        <div class="panel">\n          <h4>AIVSS v0.8</h4>\n' +
      '          <div class="aivss-big"><span class="score" style="color:' + sevColor(r.severity) + '">' + esc(scoreText(r)) + '</span><span class="of">/ 10</span></div>\n' +
      '          <div class="matrix">\n' +
      '            <span class="k">cvss_base</span><span class="v">' + esc(a.cvss_base) + "</span>\n" +
      '            <span class="k">aars</span><span class="v">' + esc(a.aars) + "</span>\n" +
      '            <span class="k">thm</span><span class="v">' + esc(a.thm) + "</span>\n" +
      '            <span class="k">mitigation_factor</span><span class="v">' + esc(a.mitigation_factor) + "</span>\n" +
      "          </div>\n        </div>\n        <div class=\"panel\">\n          <h4>Framework mappings</h4>\n" +
      '          <div style="margin-bottom:10px"><div style="' + label + '">OWASP MCP TOP 10</div><div class="chips">' + chips(r.owasp_mcp, "mcp") + "</div></div>\n" +
      '          <div style="margin-bottom:10px"><div style="' + label + '">MITRE ATLAS</div><div class="chips">' + chips(r.mitre_atlas, "atlas") + "</div></div>\n" +
      '          <div><div style="' + label + '">OWASP AGENTIC SECURITY INITIATIVE TOP 10</div><div class="chips">' + chips(r.owasp_asi, "") + "</div></div>\n" +
      "        </div>\n      </div>\n    </div>\n\n" +
      '    <div class="block"><h3>Capability chain: derivable into</h3>' + chain + "</div>\n\n" +
      '    <div class="block"><h3>Indicators of compromise</h3>\n      <ul class="ioc">' + list(r.indicators_of_compromise).map(function (i) { return "<li>" + esc(i) + "</li>"; }).join("") + "</ul>\n    </div>\n\n" +
      '    <div class="block"><h3>Remediation</h3><p>' + esc(r.remediation) + "</p></div>\n\n" +
      '    <div class="block"><h3>Record details</h3>\n      <div class="panel"><div class="evgrid">\n' +
      '        <span class="k">status</span><span class="v">' + esc(r.status) + "</span>\n" +
      '        <span class="k">schema_version</span><span class="v">' + esc(r.schema_version) + "</span>\n" +
      '        <span class="k">component_type</span><span class="v">' + (r.component_type ? esc(r.component_type) : "&mdash;") + "</span>\n" +
      '        <span class="k">detection_layer</span><span class="v">' + (r.detection_layer ? esc(r.detection_layer) : "&mdash;") + "</span>\n" +
      '        <span class="k">detection_stage</span><span class="v">' + (r.detection_stage ? esc(r.detection_stage) : "&mdash;") + "</span>\n" +
      '        <span class="k">confidence_baseline</span><span class="v">' + (r.confidence_baseline ? esc(r.confidence_baseline) : "&mdash;") + "</span>\n" +
      '        <span class="k">published</span><span class="v">' + (r.published ? day(r.published) : "&mdash;") + "</span>\n" +
      '        <span class="k">last_updated</span><span class="v">' + (r.last_updated ? day(r.last_updated) : "not recorded") + "</span>\n" +
      (r.merged_into ? '        <span class="k">merged_into</span><span class="v">' + idLink(r.merged_into) + "</span>\n" : "") +
      (r.rejection_reason ? '        <span class="k">rejection_reason</span><span class="v">' + linkify(r.rejection_reason) + "</span>\n" : "") +
      '        <span class="k">researcher</span><span class="v">' + (r.researcher ? esc(r.researcher) : "&mdash;") + "</span>\n" +
      "      </div></div>\n    </div>\n" +
      (list(r.affected_platforms).length ? '    <div class="block"><h3>Affected platforms &amp; registries</h3><div class="chips">' + platforms.map(function (p) { return '<span class="chip">' + esc(p) + "</span>"; }).join("") + "</div></div>\n" : "") +
      '\n    <div class="cite">\n      <div class="chead">\n        <h4>Reference this record</h4>\n        <button class="copy" id="citebtn">Copy</button>\n      </div>\n' +
      '      <div class="ref" id="citeref">' + id + ": " + esc(r.title) + '. Agentic Vulnerability Enumeration (AVE). <span class="pl">https://github.com/aveproject/ave/blob/main/records/' + id + ".json</span></div>\n" +
      '      <div class="ref-sub">Browse this record: <a href="registry.html#' + id + '">aveproject.org/registry.html#' + id + "</a></div>\n" +
      '      <div class="chead" style="margin-top:10px;margin-bottom:0;">\n        <span class="ref" style="margin:0;">Fetch via API: <span class="pl">curl https://api.aveproject.org/records/' + id + "</span></span>\n" +
      '        <button class="copy" id="apicitebtn">Copy</button>\n      </div>\n    </div>';
  }

  return {
    esc: esc, list: list, sevClass: sevClass, sevColor: sevColor, statusClass: statusClass, idOk: idOk, httpsUrl: httpsUrl,
    score: score, scoreText: scoreText, meterWidth: meterWidth, linkify: linkify, chips: chips, statusBadge: statusBadge,
    statusNotice: statusNotice, rowHtml: rowHtml, drawerHtml: drawerHtml, citeText: citeText, apiText: apiText,
  };
});
