/* Liebreich Software — EU CRA Reg (EU) 2024/2847 Art. 14 ENISA/CSIRT Report Engine
 * 100% Local Browser RAM (connect-src 'none'), zero network calls, zero external deps.
 * Dual Browser (window.Cra14Engine) & Node.js (module.exports) UMD module. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.Cra14Engine = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var HOUR_MS = 3600 * 1000;
  var DAY_MS = 24 * HOUR_MS;

  var REPORT_TRACKS = {
    vulnerability: {
      id: 'vulnerability',
      label: 'Art. 14(1)–(2) Actively Exploited Vulnerability (24h · 72h · 14d post-fix)',
      clause: 'Reg (EU) 2024/2847 Art. 14(1)–(2)'
    },
    incident: {
      id: 'incident',
      label: 'Art. 14(3)–(4) Severe Security Incident (24h · 72h · 1-Month)',
      clause: 'Reg (EU) 2024/2847 Art. 14(3)–(4)'
    }
  };

  var CSIRTS = [
    'DE — BSI (National CSIRT Germany)',
    'FR — ANSSI / CERT-FR (France)',
    'NL — NCSC-NL (Netherlands)',
    'IE — NCSC-IE (Ireland)',
    'SE — CERT-SE (Sweden)',
    'AT — CERT.at (Austria)',
    'BE — CCB / CERT.be (Belgium)',
    'ES — INCIBE-CERT (Spain)',
    'IT — CSIRT Italia (Italy)',
    'EU-Wide — ENISA Single Reporting Platform (SRP)'
  ];

  function pad2(n) {
    return n < 10 ? '0' + String(n) : String(n);
  }

  function addCalendarMonthUtc(dateObj) {
    var y = dateObj.getUTCFullYear();
    var m = dateObj.getUTCMonth();
    var d = dateObj.getUTCDate();
    var hh = dateObj.getUTCHours();
    var mm = dateObj.getUTCMinutes();
    var ss = dateObj.getUTCSeconds();
    var ms = dateObj.getUTCMilliseconds();

    var targetYear = m === 11 ? y + 1 : y;
    var targetMonth = (m + 1) % 12;
    var lastDay = new Date(Date.UTC(targetYear, targetMonth + 1, 0)).getUTCDate();
    var clampedDay = Math.min(d, lastDay);

    return new Date(Date.UTC(targetYear, targetMonth, clampedDay, hh, mm, ss, ms));
  }

  function formatCetDateTime(dateObj) {
    try {
      var parts = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Europe/Brussels',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
        timeZoneName: 'short'
      }).formatToParts(dateObj);
      var map = {};
      for (var i = 0; i < parts.length; i++) {
        map[parts[i].type] = parts[i].value;
      }
      var tz = map.timeZoneName || 'CET';
      if (tz === 'GMT+1') tz = 'CET';
      if (tz === 'GMT+2') tz = 'CEST';
      return map.year + '-' + map.month + '-' + map.day + ' ' + map.hour + ':' + map.minute + ' ' + tz;
    } catch (_e) {
      return dateObj.toISOString();
    }
  }

  function parseTimestamp(raw) {
    if (!raw || typeof raw !== 'string') return null;
    var trimmed = raw.trim();
    if (!trimmed) return null;
    var parsed = new Date(trimmed);
    if (isNaN(parsed.getTime())) return null;
    return parsed;
  }

  function formatRemaining(diffMs) {
    var overdue = diffMs < 0;
    var absMin = Math.floor(Math.abs(diffMs) / 60000);
    var days = Math.floor(absMin / 1440);
    var hours = Math.floor((absMin % 1440) / 60);
    var mins = absMin % 60;
    var label = days > 0
      ? (days + 'd ' + hours + 'h ' + mins + 'm')
      : (hours + 'h ' + mins + 'm');
    return {
      overdue: overdue,
      diffMs: diffMs,
      label: overdue ? ('Overdue by ' + label) : ('Remaining: ' + label)
    };
  }

  function classifyUrgency(diffMs) {
    if (diffMs < 0) return { code: 'OVERDUE', label: 'OVERDUE — Submit Immediately' };
    if (diffMs <= 4 * HOUR_MS) return { code: 'CRITICAL', label: 'CRITICAL (<= 4h)' };
    if (diffMs <= 24 * HOUR_MS) return { code: 'URGENT', label: 'URGENT (<= 24h)' };
    return { code: 'ON_TRACK', label: 'CLOCK ACTIVE' };
  }

  function sanitizeCsvCell(val) {
    var s = val == null ? '' : String(val);
    var trimmedStart = s.replace(/^[\u0000-\u0020]+/, '');
    if (/^[=+\-@\t\r]/.test(s) || /^[=+\-@]/.test(trimmedStart)) {
      s = "'" + s;
    }
    if (/[",\r\n]/.test(s)) {
      s = '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function evaluateReport(input, nowOverride) {
    var now = nowOverride ? parseTimestamp(String(nowOverride)) || new Date(nowOverride) : new Date();
    if (isNaN(now.getTime())) now = new Date();

    var data = input || {};
    var errors = [];
    var missingFields = [];

    var track = data.reportTrack === 'incident' ? 'incident' : 'vulnerability';
    var trackInfo = REPORT_TRACKS[track];

    var awarenessDate = parseTimestamp(data.awarenessIso);
    if (!awarenessDate) {
      errors.push('Manufacturer awareness timestamp (Art. 14 CRA) is missing or invalid.');
    } else if (awarenessDate.getTime() > now.getTime() + 5 * 60 * 1000) {
      errors.push('Awareness timestamp is in the future — enter the exact UTC/local detection time.');
    }

    var fixDate = null;
    if (data.fixAvailableIso && String(data.fixAvailableIso).trim()) {
      fixDate = parseTimestamp(String(data.fixAvailableIso));
      if (!fixDate) {
        errors.push('Corrective-measure availability timestamp is invalid.');
      }
    }

    var cveId = String(data.cveId || '').trim();
    if (cveId && !/^(CVE-\d{4}-\d{4,7}|CWE-\d{1,5}|EUVD-\d{4}-\d{4,7})$/i.test(cveId)) {
      errors.push('Vulnerability identifier must match CVE-YYYY-NNNN, CWE-NNN, or EUVD-YYYY-NNNN (or remain blank if unassigned).');
    }

    var cvssRaw = String(data.cvssScore == null ? '' : data.cvssScore).trim();
    var cvssVal = null;
    if (cvssRaw !== '') {
      var parsedNum = Number(cvssRaw);
      if (!isFinite(parsedNum) || parsedNum < 0 || parsedNum > 10) {
        errors.push('CVSS v3.1/4.0 score must be between 0.0 and 10.0.');
      } else {
        cvssVal = Number(parsedNum.toFixed(1));
      }
    }

    var manufacturer = String(data.manufacturer || '').trim();
    if (!manufacturer) missingFields.push('Manufacturer / Legal Entity');

    var productName = String(data.productName || '').trim();
    if (!productName) missingFields.push('Product with Digital Elements (Name & Version)');

    var purl = String(data.purl || '').trim();
    if (!purl) missingFields.push('Affected Component PURL / CycloneDX Identifier');

    var csirt = String(data.csirt || '').trim();
    if (!csirt) missingFields.push('Designated National CSIRT Jurisdiction');

    var euStates = String(data.euStates || '').trim();
    if (!euStates) missingFields.push('EU Member States Where Product Is Made Available');

    var summary = String(data.summary || '').trim();
    if (summary.length < 15) missingFields.push('Technical Description & Exploitation/Incident Nature (min. 15 chars)');

    var mitigation = String(data.mitigation || '').trim();
    if (!mitigation) missingFields.push('Corrective or Mitigating Measures / User Guidance (Art. 14(8))');

    var exploitationStatus = String(data.exploitationStatus || 'confirmed').trim();
    var userNotified = Boolean(data.userNotified);
    var psirtContact = String(data.psirtContact || '').trim();
    var reportRef = String(data.reportRef || '').trim() || ('CRA14-' + now.getUTCFullYear() + pad2(now.getUTCMonth() + 1) + pad2(now.getUTCDate()) + '-01');
    var rootCause = String(data.rootCause || '').trim();

    if (errors.length > 0) {
      return {
        valid: false,
        errors: errors,
        missingFields: missingFields,
        completenessPct: 0,
        deadlines: null,
        checklist: [],
        normalized: null
      };
    }

    var d24 = new Date(awarenessDate.getTime() + 24 * HOUR_MS);
    var d72 = new Date(awarenessDate.getTime() + 72 * HOUR_MS);

    var dFinal;
    var finalStageLabel;
    var finalClause;
    var finalBasisNote;
    if (track === 'vulnerability') {
      var anchor = fixDate || awarenessDate;
      dFinal = new Date(anchor.getTime() + 14 * DAY_MS);
      finalStageLabel = 'Stage 3 · 14-Day Final Vulnerability Report';
      finalClause = 'CRA Art. 14(2)(c)';
      finalBasisNote = fixDate
        ? ('Anchored to corrective-measure release (' + formatCetDateTime(fixDate) + ') + 14 days')
        : 'No fix date entered yet — provisional clock shown from awareness + 14 days (statutory 14d runs from fix availability)';
    } else {
      dFinal = addCalendarMonthUtc(d72);
      finalStageLabel = 'Stage 3 · 1-Month Final Incident Report';
      finalClause = 'CRA Art. 14(4)(c)';
      finalBasisNote = '1 calendar month after 72-hour incident notification (' + formatCetDateTime(d72) + ')';
    }

    var rem24 = formatRemaining(d24.getTime() - now.getTime());
    var rem72 = formatRemaining(d72.getTime() - now.getTime());
    var remFinal = formatRemaining(dFinal.getTime() - now.getTime());

    var mandatoryTotal = 7;
    var mandatoryDone = Math.max(0, mandatoryTotal - missingFields.length);
    var completenessPct = Math.round((mandatoryDone / mandatoryTotal) * 100);

    var checklist = [
      {
        stage: '24h',
        clause: track === 'vulnerability' ? 'Art. 14(2)(a) CRA' : 'Art. 14(4)(a) CRA',
        title: 'Early Warning to Designated CSIRT & ENISA SRP (<= 24h)',
        done: Boolean(manufacturer && productName && csirt && euStates && summary.length >= 15),
        detail: 'Indicate affected EU Member States and whether active exploitation or malicious/unlawful cause is suspected.'
      },
      {
        stage: '72h',
        clause: track === 'vulnerability' ? 'Art. 14(2)(b) CRA' : 'Art. 14(4)(b) CRA',
        title: 'Formal Notification & Severity Assessment (<= 72h)',
        done: Boolean(purl && mitigation && (cvssVal !== null || cveId)),
        detail: 'Provide affected PURL/SBOM component, CVSS/severity assessment, nature of exploitation/impact, and initial corrective or mitigating measures.'
      },
      {
        stage: track === 'vulnerability' ? '14d' : '1M',
        clause: finalClause,
        title: track === 'vulnerability' ? 'Final Vulnerability Report (<= 14d post-fix)' : 'Final Incident Report (<= 1 month post-72h)',
        done: Boolean(rootCause.length >= 10 && mitigation && (track === 'incident' || Boolean(fixDate))),
        detail: track === 'vulnerability'
          ? 'Detail severity, impact, attacker/exploitation info if known, and confirmed corrective or mitigating measure.'
          : 'Detail incident severity/impact, root-cause threat type, and applied or ongoing remediation measures.'
      },
      {
        stage: 'Users',
        clause: 'Art. 14(8) CRA',
        title: 'Impacted User Notification & Mitigation Advisory',
        done: userNotified && Boolean(mitigation),
        detail: userNotified
          ? 'User notification marked active: preserve copy of customer mitigation advisory alongside CSAF 2.0 VEX.'
          : 'Prepare timely user notification describing risk and concrete mitigating measures without undue delay.'
      }
    ];

    var normalized = {
      schema: 'liebreich.cra14.enisa.v1',
      legal_reference: 'Regulation (EU) 2024/2847 (EU Cyber Resilience Act) Art. 14 — mandatory reporting in force since 11 September 2026; technical dossier generator, not legal advice',
      generated_utc: now.toISOString(),
      report_ref: reportRef,
      track: track,
      track_label: trackInfo.label,
      manufacturer: manufacturer,
      psirt_contact: psirtContact || 'security@example.com (enter PSIRT contact)',
      product_name: productName,
      affected_purl: purl,
      cve_or_cwe_id: cveId || 'UNASSIGNED-PENDING-CNA',
      cvss_score: cvssVal,
      designated_csirt: csirt,
      affected_eu_member_states: euStates,
      exploitation_status: exploitationStatus,
      user_notification_art14_8: userNotified,
      awareness_utc: awarenessDate.toISOString(),
      awareness_cet: formatCetDateTime(awarenessDate),
      fix_available_utc: fixDate ? fixDate.toISOString() : null,
      summary: summary,
      mitigation: mitigation,
      root_cause: rootCause
    };

    return {
      valid: true,
      errors: [],
      missingFields: missingFields,
      completenessPct: completenessPct,
      deadlines: {
        stage24h: {
          stage: 'Stage 1 · 24h Early Warning',
          clause: track === 'vulnerability' ? 'CRA Art. 14(2)(a)' : 'CRA Art. 14(4)(a)',
          utc: d24.toISOString(),
          cet: formatCetDateTime(d24),
          remaining: rem24,
          urgency: classifyUrgency(rem24.diffMs)
        },
        stage72h: {
          stage: 'Stage 2 · 72h Notification',
          clause: track === 'vulnerability' ? 'CRA Art. 14(2)(b)' : 'CRA Art. 14(4)(b)',
          utc: d72.toISOString(),
          cet: formatCetDateTime(d72),
          remaining: rem72,
          urgency: classifyUrgency(rem72.diffMs)
        },
        stageFinal: {
          stage: finalStageLabel,
          clause: finalClause,
          utc: dFinal.toISOString(),
          cet: formatCetDateTime(dFinal),
          basisNote: finalBasisNote,
          remaining: remFinal,
          urgency: classifyUrgency(remFinal.diffMs)
        }
      },
      checklist: checklist,
      normalized: normalized
    };
  }

  function buildCanonicalPayloadString(report) {
    return JSON.stringify({
      schema: report.normalized.schema,
      report_ref: report.normalized.report_ref,
      track: report.normalized.track,
      manufacturer: report.normalized.manufacturer,
      product_name: report.normalized.product_name,
      affected_purl: report.normalized.affected_purl,
      cve_or_cwe_id: report.normalized.cve_or_cwe_id,
      cvss_score: report.normalized.cvss_score,
      designated_csirt: report.normalized.designated_csirt,
      affected_eu_member_states: report.normalized.affected_eu_member_states,
      awareness_utc: report.normalized.awareness_utc,
      stage24h_utc: report.deadlines.stage24h.utc,
      stage72h_utc: report.deadlines.stage72h.utc,
      stageFinal_utc: report.deadlines.stageFinal.utc,
      summary: report.normalized.summary,
      mitigation: report.normalized.mitigation
    });
  }

  function computeSha256Hex(text) {
    var str = String(text || '');
    if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle && typeof TextEncoder !== 'undefined') {
      var bytes = new TextEncoder().encode(str);
      return globalThis.crypto.subtle.digest('SHA-256', bytes).then(function (buf) {
        var arr = new Uint8Array(buf);
        var hex = '';
        for (var i = 0; i < arr.length; i++) {
          hex += arr[i].toString(16).padStart(2, '0');
        }
        return hex;
      });
    }
    if (typeof require === 'function') {
      var nodeCrypto = require('crypto');
      return Promise.resolve(nodeCrypto.createHash('sha256').update(str, 'utf8').digest('hex'));
    }
    return Promise.resolve('unavailable-no-webcrypto');
  }

  function buildEnisaSrpJson(report, sha256Hex) {
    if (!report || !report.valid) return null;
    return {
      schema: report.normalized.schema,
      zero_egress_proof: 'Computed 100% locally in browser RAM (connect-src none, 0 server bytes)',
      sha256_integrity_digest: sha256Hex || '',
      completeness_pct: report.completenessPct,
      missing_fields: report.missingFields,
      report: report.normalized,
      deadlines: {
        early_warning_24h: {
          clause: report.deadlines.stage24h.clause,
          deadline_utc: report.deadlines.stage24h.utc,
          deadline_cet: report.deadlines.stage24h.cet
        },
        notification_72h: {
          clause: report.deadlines.stage72h.clause,
          deadline_utc: report.deadlines.stage72h.utc,
          deadline_cet: report.deadlines.stage72h.cet
        },
        final_report: {
          clause: report.deadlines.stageFinal.clause,
          deadline_utc: report.deadlines.stageFinal.utc,
          deadline_cet: report.deadlines.stageFinal.cet,
          basis: report.deadlines.stageFinal.basisNote
        }
      },
      checklist: report.checklist
    };
  }

  function buildCsafAdvisoryJson(report, sha256Hex) {
    if (!report || !report.valid) return null;
    var n = report.normalized;
    var prodId = 'PROD-001';
    var vulnObj = {
      cve: /^CVE-/i.test(n.cve_or_cwe_id) ? n.cve_or_cwe_id.toUpperCase() : undefined,
      title: n.product_name + ' — ' + n.cve_or_cwe_id,
      notes: [
        { category: 'description', title: 'Technical Summary', text: n.summary },
        { category: 'other', title: 'EU CRA Art. 14 Context', text: n.track_label + ' | CSIRT: ' + n.designated_csirt + ' | EU Member States: ' + n.affected_eu_member_states }
      ],
      product_status: {
        known_affected: [prodId]
      },
      remediations: [
        {
          category: 'mitigation',
          details: n.mitigation,
          product_ids: [prodId]
        }
      ]
    };
    if (!vulnObj.cve) delete vulnObj.cve;
    if (n.cvss_score !== null) {
      vulnObj.scores = [
        {
          products: [prodId],
          cvss_v3: {
            version: '3.1',
            baseScore: n.cvss_score,
            baseSeverity: n.cvss_score >= 9.0 ? 'CRITICAL' : (n.cvss_score >= 7.0 ? 'HIGH' : (n.cvss_score >= 4.0 ? 'MEDIUM' : 'LOW'))
          }
        }
      ];
    }
    return {
      document: {
        category: 'csaf_vex',
        csaf_version: '2.0',
        title: 'EU CRA Art. 14 Advisory — ' + n.product_name + ' (' + n.cve_or_cwe_id + ')',
        publisher: {
          category: 'vendor',
          name: n.manufacturer || 'Manufacturer',
          namespace: 'https://liebreichsoftware.com/tools/eu-cra-art14-enisa-report/'
        },
        tracking: {
          id: n.report_ref,
          status: 'draft',
          version: '1',
          initial_release_date: n.generated_utc,
          current_release_date: n.generated_utc,
          revision_history: [
            {
              date: n.generated_utc,
              number: '1',
              summary: 'Initial EU CRA Art. 14 draft generated locally in browser RAM (SHA-256: ' + (sha256Hex || '') + ').'
            }
          ]
        }
      },
      product_tree: {
        full_product_names: [
          {
            product_id: prodId,
            name: n.product_name || 'Affected Product',
            product_identification_helper: {
              purl: n.affected_purl || undefined
            }
          }
        ]
      },
      vulnerabilities: [vulnObj]
    };
  }

  function buildSafeCsv(report, sha256Hex) {
    if (!report || !report.valid) return '';
    var n = report.normalized;
    var d = report.deadlines;
    var rows = [
      ['Field', 'Value'],
      ['Report Reference', n.report_ref],
      ['CRA Art. 14 Track', n.track_label],
      ['Manufacturer', n.manufacturer],
      ['PSIRT Contact', n.psirt_contact],
      ['Product with Digital Elements', n.product_name],
      ['Affected Component (PURL)', n.affected_purl],
      ['CVE / CWE / EUVD ID', n.cve_or_cwe_id],
      ['CVSS Score', n.cvss_score === null ? 'Not scored' : String(n.cvss_score)],
      ['Designated CSIRT', n.designated_csirt],
      ['Affected EU Member States', n.affected_eu_member_states],
      ['Exploitation Status', n.exploitation_status],
      ['User Notification (Art. 14(8))', n.user_notification_art14_8 ? 'yes' : 'no'],
      ['Manufacturer Awareness (UTC)', n.awareness_utc],
      ['Stage 1: 24h Early Warning', d.stage24h.cet + ' (' + d.stage24h.utc + ')'],
      ['Stage 2: 72h Notification', d.stage72h.cet + ' (' + d.stage72h.utc + ')'],
      [d.stageFinal.stage, d.stageFinal.cet + ' (' + d.stageFinal.utc + ')'],
      ['Summary', n.summary],
      ['Mitigation / Corrective Measure', n.mitigation],
      ['Root Cause / Threat Type', n.root_cause],
      ['Completeness (%)', String(report.completenessPct)],
      ['Local SHA-256 Digest', sha256Hex || '']
    ];
    return rows.map(function (r) {
      return sanitizeCsvCell(r[0]) + ',' + sanitizeCsvCell(r[1]);
    }).join('\r\n') + '\r\n';
  }

  function toLocalDatetimeInputValue(dateObj) {
    return (
      dateObj.getFullYear() + '-' +
      pad2(dateObj.getMonth() + 1) + '-' +
      pad2(dateObj.getDate()) + 'T' +
      pad2(dateObj.getHours()) + ':' +
      pad2(dateObj.getMinutes())
    );
  }

  function getDemoPsirtDrill(nowOverride) {
    var now = nowOverride ? new Date(nowOverride) : new Date();
    var aware = new Date(now.getTime() - (3 * HOUR_MS + 20 * 60 * 1000));
    var fix = new Date(now.getTime() + 12 * HOUR_MS);
    return {
      reportRef: 'CRA14-PSIRT-DRILL-2026-01',
      reportTrack: 'vulnerability',
      manufacturer: 'Helios Industrial Telemetry GmbH (Synthetic Drill)',
      psirtContact: 'psirt@example.invalid',
      productName: 'Helios Edge Gateway Firmware v3.4.1',
      purl: 'pkg:npm/helios-rpc-deserializer@2.1.4',
      cveId: 'CVE-2026-48192',
      cvssScore: '9.8',
      csirt: CSIRTS[0],
      euStates: 'DE, FR, NL, AT, BE (Commercial EU industrial distribution)',
      exploitationStatus: 'confirmed',
      userNotified: true,
      awarenessIso: aware.toISOString(),
      awarenessLocalInput: toLocalDatetimeInputValue(aware),
      fixAvailableIso: fix.toISOString(),
      fixLocalInput: toLocalDatetimeInputValue(fix),
      summary: 'Active exploitation confirmed against unauthenticated RPC payload deserialization in bundled component helios-rpc-deserializer@2.1.4 permitting remote code execution on exposed edge gateways.',
      mitigation: 'Immediate workaround: restrict TCP/8443 management interface to internal VPN ACLs. Hotfix firmware v3.4.2 removes unsafe deserialization and ships signed CycloneDX 1.6 SBOM + CSAF 2.0 VEX.',
      rootCause: 'Untrusted object deserialization (CWE-502) in third-party RPC dependency introduced during 3.4.0 build.'
    };
  }

  return {
    REPORT_TRACKS: REPORT_TRACKS,
    CSIRTS: CSIRTS,
    addCalendarMonthUtc: addCalendarMonthUtc,
    formatCetDateTime: formatCetDateTime,
    sanitizeCsvCell: sanitizeCsvCell,
    evaluateReport: evaluateReport,
    buildCanonicalPayloadString: buildCanonicalPayloadString,
    computeSha256Hex: computeSha256Hex,
    buildEnisaSrpJson: buildEnisaSrpJson,
    buildCsafAdvisoryJson: buildCsafAdvisoryJson,
    buildSafeCsv: buildSafeCsv,
    toLocalDatetimeInputValue: toLocalDatetimeInputValue,
    getDemoPsirtDrill: getDemoPsirtDrill
  };
});
