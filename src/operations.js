import { buildMergeOperations } from './dedup-engine.js';
import { canEdit, draftFromItem } from './vault-items.js';
import { t } from './i18n.js';

export function planMerge(groups) {
  const plans = [], errors = [], used = new Set();
  for (const group of groups) {
    const { items, label } = group;
    const fail = reason => errors.push({ label, reason });
    const keep = group.keepItem ?? items[group.selectedKeepIndex ?? 0];
    if (items.length < 2 || !items.includes(keep) || items.some(i => !i.id || !canEdit(i) || i.type !== 1)) {
      fail(t('merge.unsupported.metadata'));
      continue;
    }
    if (new Set(items.map(i => i.id)).size !== items.length || items.some(i => used.has(i.id))) {
      fail(t('merge.overlap'));
      continue;
    }
    const result = buildMergeOperations([{ ...group, keepItem: keep }]);
    if (result.errors.length) {
      fail(result.errors[0].reason);
      continue;
    }
    const draft = group.alreadyUpdated ? undefined : result.toUpdate[0];
    const remove = items.filter(i => i.id !== keep.id);
    plans.push({ label, keep, remove, items, draft, alreadyUpdated: !!group.alreadyUpdated, differences: group.diffFields || [] });
    items.forEach(item => used.add(item.id));
  }
  return { plans, errors };
}

export function selectFields(plan, choices) {
  const data = { ...plan.draft };
  for (const field of ['name','notes','folderId','uris','fields']) {
    const item = plan.items[choices[field]];
    if (item) data[field] = draftFromItem(item)[field];
  }
  return data;
}

export function changedUrls(item, from, to, match) {
  if (!canEdit(item) || item.type !== 1) return null;
  const draft = draftFromItem(item);
  let changed = false;
  draft.uris = draft.uris.map(u => {
    if (!u.uri || (from && u.uri !== from)) return u;
    const uri = to || u.uri;
    const next = match === 'keep' ? u.match : match === '' ? null : Number(match);
    if (uri !== u.uri || next !== u.match) changed = true;
    return { uri, match: next };
  });
  return changed ? draft : null;
}

export async function runChunks(ids, action, progress = () => {}, size = 100) {
  const failed = [], done = [];
  for (let i = 0; i < ids.length; i += size) {
    const chunk = ids.slice(i, i + size);
    try {
      await action(chunk);
      done.push(...chunk);
    } catch (error) {
      failed.push({ ids: chunk, reason: error.message, stage: error.stage });
    }
    progress(Math.min(ids.length, i + size), ids.length);
  }
  return { done, failed };
}

// A group may have committed an update before a later request fails. Only count
// acknowledged chunks, and keep a record of which donors still need review.
export async function executeMerges(plans, { check, write, trash, progress = () => {} }) {
  let succeeded = 0, deleted = 0;
  const failures = [];
  for (const [i, plan] of plans.entries()) {
    let pending = [...plan.remove];
    let kept = plan.keep;
    let updated = plan.alreadyUpdated === true;
    try {
      for (const item of plan.items) await check(item);
      if (plan.draft) {
        kept = await write(plan.keep, plan.draft);
        if (!kept || kept.id !== plan.keep.id) throw new Error('Missing verified item');
        updated = true;
      }
      while (pending.length) {
        const chunk = pending.slice(0, 100);
        // Revalidate after a write or between chunks before discarding any original.
        if (updated || pending.length !== plan.remove.length) {
          for (const item of chunk) await check(item);
        }
        await check(kept);
        await trash(chunk.map(i => i.id));
        deleted += chunk.length;
        pending = pending.slice(chunk.length);
      }
      succeeded++;
    } catch (error) {
      failures.push({
        label: plan.label, reason: error.message, keep: plan.keep.id, updated,
        revision: kept?.raw?.RevisionDate,
        donors: pending.map(item => ({ id:item.id, revision:item.raw.RevisionDate })),
      });
    }
    progress(i + 1, plans.length);
  }
  return { succeeded, deleted, failures };
}

export function resumeMerges(failures, active) {
  const current = new Map(active.map(item => [item.id, item]));
  const groups = [];
  for (const failure of failures) {
    const keep = current.get(failure.keep);
    if (!keep || keep.raw.RevisionDate !== failure.revision) continue;
    const donors = failure.donors.flatMap(({ id, revision }) => {
      const item = current.get(id);
      return item && item.raw.RevisionDate === revision ? [item] : [];
    });
    if (!donors.length) continue;
    groups.push({
      type:'exact', label:failure.label, items:[keep, ...donors], keepItem:keep,
      alreadyUpdated: failure.updated,
    });
  }
  return groups;
}

// Reject stale or restored records, particularly before an irreversible deletion.
export function checkBatchSnapshot(items, current, trashed) {
  const index = new Map((trashed ? current.Trash : current.Ciphers).map(raw => [raw.Id, raw]));
  for (const item of items) {
    const fresh = index.get(item.id);
    if (!fresh || !fresh.RevisionDate || item.type !== fresh.Type ||
        item.raw.RevisionDate !== fresh.RevisionDate || item.raw.DeletedDate !== fresh.DeletedDate ||
        (item.raw.Key ?? null) !== (fresh.Key ?? null) || fresh.OrganizationId ||
        fresh._original?.edit === false || fresh._original?.Edit === false) {
      throw new Error(t('batch.changed'));
    }
  }
}
