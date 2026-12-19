// api/stats.js
//
// GET /api/stats — returns aggregate usage counters (never link content,
// never raw IPs). Protected by STATS_SECRET, a private value that must
// NEVER be reused from APP_SECRET (see check-link.js): APP_SECRET is
// inlined into the mobile app bundle and anyone who decompiles the app
// could extract it, which would also hand them access to these stats.
// STATS_SECRET only ever lives server-side and in your own notes.
//
// Auth: an `x-stats-secret` header only. A `?secret=` query parameter is
// refused on purpose: URLs end up in browser history and access logs.
// The comparison is constant-time so response timing doesn't leak how much
// of a guess was right.

import { timingSafeEqual } from 'node:crypto';
import { getRedis } from './_lib/redis.js';
import { STATUSES, TOTAL_KEY, statusKey, dauKey, lastNDatesUTC, monthUTC, webRiskCallsKey, webRiskUnavailableKey } from './_lib/stats.js';

// Google Web Risk Lookup API free tier (calls per month), shown next to
// the month's usage so the owner can see how close the quota is.
const WEBRISK_FREE_MONTHLY_CALLS = 100000;

const MAX_DAYS = 30;
const DEFAULT_DAYS = 7;

function isAuthorized(req) {
  const expected = process.env.STATS_SECRET;
  if (!expected) return false; // unlike check-link's APP_SECRET, this must be configured to work at all
  const provided = req.headers && req.headers['x-stats-secret'];
  if (typeof provided !== 'string') return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).json({ error: 'Method not allowed' });
  }

  if (!isAuthorized(req)) {
    return res.status(401).json({ error: 'unauthorized' });
  }

  const redis = getRedis();
  if (!redis) {
    return res.status(503).json({ error: 'Stats storage is not configured (UPSTASH_REDIS_REST_URL/TOKEN missing)' });
  }

  const requestedDays = parseInt((req.query && req.query.days) || DEFAULT_DAYS, 10);
  const days = Math.min(Math.max(Number.isFinite(requestedDays) ? requestedDays : DEFAULT_DAYS, 1), MAX_DAYS);
  const dates = lastNDatesUTC(days);

  try {
    const month = monthUTC();
    const [total, webRiskCalls, webRiskUnavailable, ...rest] = await Promise.all([
      redis.get(TOTAL_KEY),
      redis.get(webRiskCallsKey(month)),
      redis.get(webRiskUnavailableKey(month)),
      ...STATUSES.map((s) => redis.get(statusKey(s))),
      ...dates.map((d) => redis.scard(dauKey(d))),
    ]);

    const statusCounts = rest.slice(0, STATUSES.length);
    const dayCounts = rest.slice(STATUSES.length);

    const byStatus = {};
    STATUSES.forEach((s, i) => {
      byStatus[s] = Number(statusCounts[i]) || 0;
    });

    const uniqueUsersByDay = {};
    dates.forEach((d, i) => {
      uniqueUsersByDay[d] = Number(dayCounts[i]) || 0;
    });

    return res.status(200).json({
      totalChecks: Number(total) || 0,
      byStatus,
      uniqueUsersByDay,
      webRisk: {
        month,
        calls: Number(webRiskCalls) || 0,
        freeMonthlyCalls: WEBRISK_FREE_MONTHLY_CALLS,
        checksWithoutWebRisk: Number(webRiskUnavailable) || 0,
      },
    });
  } catch (err) {
    console.error('stats error:', err);
    return res.status(500).json({ error: 'Failed to read stats' });
  }
}
