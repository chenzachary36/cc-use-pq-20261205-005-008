// Resolves which confirmed work mode, if any, governs a particular reading.
//
// A mode threshold set is applied only when BOTH dimensions are determinate
// from verified evidence:
//   * scope: the reading's gateway is listed on the work window;
//   * time:  the reading's observed instant lies inside an evidenced interval.
//
// Planned times are declarations only and are never used as endpoint facts.
// A window with both actual endpoints confirmed covers [startAt, endAt] with
// certainty "certain". A window with only a verified start is open-ended:
// readings at or after start are covered with certainty "provisional" because
// a missing end confirmation may still arrive late. An end-only window cannot
// establish its lower bound, and a declared window has no endpoint facts at
// all, so neither can govern a reading yet.

export function coverageOf(window, observedAt) {
  const hasStart = window.start_at !== null && window.start_at !== undefined;
  const hasEnd = window.end_at !== null && window.end_at !== undefined;
  if (hasStart && hasEnd) {
    if (observedAt >= window.start_at && observedAt <= window.end_at) {
      return { covers: true, certainty: 'certain', missing: [] };
    }
    return { covers: false, certainty: 'none', missing: [] };
  }
  if (hasStart) {
    if (observedAt >= window.start_at) {
      return { covers: true, certainty: 'provisional', missing: ['end'] };
    }
    return { covers: false, certainty: 'none', missing: ['end'] };
  }
  if (hasEnd) {
    // The upper bound is known but the start is not; membership of an arbitrary
    // reading cannot be determined from evidence.
    return { covers: false, certainty: 'none', missing: ['start'] };
  }
  return { covers: false, certainty: 'none', missing: ['start', 'end'] };
}

function loadModes(q, siteId) {
  const row = q.get('SELECT * FROM site_work_modes WHERE site = ?', siteId);
  if (!row) {
    return { revision: 0, modes: {} };
  }
  return { revision: row.revision, modes: JSON.parse(row.modes_json) };
}

function contextSummary(candidate) {
  return {
    windowCode: candidate.window.code,
    mode: candidate.window.mode,
    modePolicyRevision: candidate.modeRevision,
    certainty: candidate.certainty,
    state: candidate.window.state,
    startAt: candidate.window.start_at ?? null,
    endAt: candidate.window.end_at ?? null,
    missing: candidate.missing,
  };
}

function rank(candidate) {
  // Fully evidenced intervals first; among equal certainty prefer the later
  // verified start (the activity that most recently governs the timeline),
  // then the code for a total deterministic order.
  const certaintyRank = candidate.certainty === 'certain' ? 2 : 1;
  return [certaintyRank, candidate.window.start_at ?? 0, candidate.window.code];
}

function compareCandidates(left, right) {
  const a = rank(left);
  const b = rank(right);
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] < b[i]) return 1;
    if (a[i] > b[i]) return -1;
  }
  return 0;
}

export function resolveWorkContext(q, site, gateway, observedAt) {
  const siteId = typeof site === 'string' ? site : site.id;
  const { revision, modes } = loadModes(q, siteId);
  const windows = q.all('SELECT * FROM work_windows WHERE site = ? ORDER BY code', siteId);
  const candidates = [];
  for (const window of windows) {
    const scope = JSON.parse(window.scope_json);
    if (!scope.includes(gateway)) {
      continue;
    }
    const coverage = coverageOf(window, observedAt);
    if (!coverage.covers) {
      continue;
    }
    const mode = modes[window.mode];
    if (!mode) {
      // The mode has no published threshold set; nothing to apply.
      continue;
    }
    candidates.push({ window, mode, modeRevision: revision, ...coverage });
  }
  if (candidates.length === 0) {
    return null;
  }
  candidates.sort(compareCandidates);
  const chosen = candidates[0];
  const conflicting = candidates.filter((candidate) =>
    candidate.certainty === 'certain' && candidate.window.mode !== chosen.window.mode);
  return {
    ...contextSummary(chosen),
    modeThresholds: {
      pressureMinKpa: chosen.mode.pressureMinKpa,
      flowMaxLpm: chosen.mode.flowMaxLpm,
    },
    ambiguous: conflicting.length > 0,
    alternatives: candidates.slice(1).map(contextSummary),
  };
}

export function withModeThresholds(siteRow, context) {
  if (!context) {
    return siteRow;
  }
  return {
    ...siteRow,
    pressure_min: context.modeThresholds.pressureMinKpa,
    flow_max: context.modeThresholds.flowMaxLpm,
  };
}
