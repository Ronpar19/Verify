// LinkCheckerScreen.js
//
// Drop this into your Expo app (e.g. as a screen) and wire it into your
// navigator. Requires:
//   npx expo install expo-clipboard expo-localization react-native-svg expo-linear-gradient
//
// Point API_URL at your deployed Vercel backend (see the README).
//
// Multi-language: UI text lives in translations.js. Default language is
// picked from the device's locale (Localization.getLocales()); if the
// device isn't set to one of our 5 supported languages, we fall back to
// Hebrew. The small globe button (top-right) opens a popover so the user
// can override this manually at any time. The chosen language code is
// also sent to the backend as `lang` so the returned `details` text (Web
// Risk / heuristic explanations) comes back in the same language.

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  SafeAreaView,
  View,
  Text,
  TextInput,
  TouchableOpacity,
  Pressable,
  Modal,
  ActivityIndicator,
  ScrollView,
  Linking,
  StyleSheet,
  Platform,
} from 'react-native';
import { LinearGradient } from 'expo-linear-gradient';
import { SvgXml } from 'react-native-svg';
import * as Clipboard from 'expo-clipboard';
import * as Localization from 'expo-localization';
import { LANGUAGES, STRINGS, isRTL, getDeviceDefaultLanguage } from './translations';
import { extractUrls } from './extractUrls';
import { analyzeMessage, entityName } from './messageAnalysis';
import { rowDirection, fixedRowDirection, applyDocumentDirection } from './direction';
import { getTermsBody, TERMS_UPDATED_DATE } from './terms';
import { statusIconXml, statusLogoXml, STATUS_LOGO_ASPECT } from './statusIcons';
import {
  LinkLogoIcon,
  GlobeIcon,
  MenuIcon,
  AppleIcon,
  AndroidIcon,
  SearchIcon,
  ClipboardIcon,
  CheckIcon,
  CloseIcon,
  ShieldIcon,
  BoltIcon,
  SearchAdvancedIcon,
  WarningIcon,
  WifiOffIcon,
  RetryIcon,
  InfoIcon,
  BanIcon,
  LockIcon,
  TrashIcon,
  PhoneIcon,
} from './icons';

// Prefer an EXPO_PUBLIC_ env var (Expo inlines these at build time) so you
// don't have to hardcode the URL. Falls back to a literal you should edit.
const API_URL =
  process.env.EXPO_PUBLIC_API_URL || 'https://YOUR-PROJECT.vercel.app/api/check-link';

// Partial abuse protection only — see README "Part D". Since this is
// inlined into the app bundle at build time, it stops someone who just
// finds the bare endpoint URL, not someone who decompiles the app.
const APP_SECRET = process.env.EXPO_PUBLIC_APP_SECRET || '';

// The PWA build of this same app (what the iOS "Add to Home Screen" flow
// points at) and the standalone Android APK it serves.
const WEB_APP_URL = 'https://verifyweb-phi.vercel.app';
const APK_URL = `${WEB_APP_URL}/link-checker.apk`;
export const PRIVACY_URL = `${WEB_APP_URL}/privacy`;
// The privacy page in the reader's language (Hebrew is the original at /privacy).
export function privacyUrlFor(lang) {
  return lang && lang !== 'he' ? `${PRIVACY_URL}/${lang}/` : PRIVACY_URL;
}

// A check that hasn't answered by now is treated as "couldn't check" (the
// error state), never as a verdict.
const REQUEST_TIMEOUT_MS = 15000;

export const COLORS = {
  bg: '#EEF0F6',
  surface: '#FFFFFF',
  text: '#1B1E2B',
  textSecondary: '#5F6478',
  border: '#E4E7F0',
  chipBg: '#EEF1FC',
  neutralBg: '#F4F6FA',
  outlineBorder: '#C9CDDA',
  accent: '#3F5AE0',
  accentDark: '#2E42B0',
  busy: '#8C99E8',
  success: '#1FA25A',
  successBg: '#E6F6ED',
  successBorder: '#CDEBDA',
  danger: '#C62828',
  dangerBg: '#FBE9E8',
  dangerBorder: '#F5D2D0',
  unknown: '#8A5B0B',
  unknownBg: '#FDF3E3',
  unknownBorder: '#F3E1B8',
};

// Full-screen theme per check result. idle/loading keep the app's normal
// light look; safe/danger/unknown recolor the background, logo, corner
// buttons and check button to match the verdict.
const STATUS_THEMES = {
  idle: {
    bg: [COLORS.bg, COLORS.bg],
    titleColor: COLORS.text,
    taglineColor: COLORS.textSecondary,
    cornerBg: COLORS.surface,
    cornerBorder: COLORS.border,
    cornerIcon: COLORS.textSecondary,
    inputIcon: COLORS.accent,
    buttonGradient: [COLORS.accent, COLORS.accentDark],
  },
  safe: {
    bg: ['#EAF6EC', '#DCEEDF'],
    titleColor: '#173F29',
    taglineColor: '#3E6B4F',
    cornerBg: 'rgba(255,255,255,0.6)',
    cornerBorder: 'rgba(23,63,41,0.15)',
    cornerIcon: '#1E4B32',
    inputIcon: COLORS.success,
    buttonGradient: ['#157F45', '#146B3A'],
  },
  danger: {
    bg: ['#7A2020', '#B33636'],
    titleColor: '#FFFFFF',
    taglineColor: 'rgba(255,255,255,0.85)',
    cornerBg: 'rgba(255,255,255,0.18)',
    cornerBorder: 'rgba(255,255,255,0.25)',
    cornerIcon: '#FFFFFF',
    inputIcon: COLORS.danger,
    buttonGradient: ['#6B1717', '#4A1010'],
  },
  unknown: {
    bg: ['#FBF2D9', '#F7E7BE'],
    titleColor: '#5C3D08',
    taglineColor: '#6E5220',
    cornerBg: 'rgba(255,255,255,0.6)',
    cornerBorder: 'rgba(185,119,14,0.2)',
    cornerIcon: '#5C3D08',
    inputIcon: COLORS.unknown,
    buttonGradient: ['#8A5B0B', '#6E4808'],
  },
};
function themeFor(status) {
  return STATUS_THEMES[status] || STATUS_THEMES.idle;
}

// If a message has several links, the overall verdict should be the most
// cautious one found across all of them — danger beats unknown beats error
// beats safe, and it only ever escalates (never downgrades) as results come
// in. 'error' (a link we couldn't check) outranks safe so a message is never
// called safe while part of it went unchecked, but a link that was actually
// found suspicious still wins over one that wasn't checked at all.
const SEVERITY = { safe: 0, error: 1, unknown: 2, danger: 3 };
function worstOf(current, next) {
  return SEVERITY[next] > SEVERITY[current] ? next : current;
}

function paletteFor(status) {
  if (status === 'safe') return { fg: COLORS.success, bg: COLORS.successBg, border: COLORS.successBorder };
  if (status === 'danger') return { fg: COLORS.danger, bg: COLORS.dangerBg, border: COLORS.dangerBorder };
  if (status === 'error') return { fg: COLORS.textSecondary, bg: COLORS.bg, border: COLORS.border };
  return { fg: COLORS.unknown, bg: COLORS.unknownBg, border: COLORS.unknownBorder };
}

function normalizeUrl(url) {
  if (!url) return url;
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`;
}

// Wraps a URL/domain in Unicode LTR-isolate marks so it keeps its own
// left-to-right order inside a Hebrew/Arabic sentence.
function ltrIsolate(text) {
  return `\u2066${text}\u2069`;
}

function hostnameOf(url) {
  try {
    return new URL(normalizeUrl(url)).hostname;
  } catch (e) {
    return url;
  }
}

// Small in-card status glyph — plain check / X / "?", not one of the big
// logo SVGs (those are reserved for LogoBadge below).
function statusA11yLabel(status, t) {
  if (status === 'safe') return t.safeTitle;
  if (status === 'danger') return t.dangerTitle;
  if (status === 'unknown') return t.unknownTitle;
  if (status === 'error') return t.a11yNotChecked;
  if (status === 'loading') return t.a11yCheckingLink;
  return t.a11yPendingLink;
}

function StatusIcon({ status, size = 24 }) {
  if (status === 'safe') return <CheckIcon size={size} color={COLORS.success} />;
  if (status === 'danger') return <CloseIcon size={size} color={COLORS.danger} />;
  if (status === 'unknown') return <WarningIcon size={size} color={COLORS.unknown} />;
  if (status === 'error') {
    return <Text style={{ fontSize: size * 0.85, fontWeight: '800', color: COLORS.textSecondary }}>!</Text>;
  }
  return <LinkLogoIcon size={size * 0.7} color={COLORS.textSecondary} />;
}

// The big app logo in the header, next to "Verify" — one of the four
// link_*_4k_white_outline.svg files, swapped whole (not just recolored) to
// match the current check result. 'idle'/'loading' fall back to the blue
// tile via statusIconXml's default branch. statusLogoXml clips out the
// source files' own cream page-background so the tile sits frameless on
// the app's own background.
function LogoBadge({ status }) {
  // "Couldn't check" gets a plain tile with no badge: the default artwork
  // carries a check mark, which must never sit above an unchecked link.
  if (status === 'error') {
    return (
      <View style={styles.logoBox}>
        <View style={styles.logoPlainTile}>
          <LinkLogoIcon size={36} color="#fff" />
        </View>
      </View>
    );
  }
  return (
    <View style={styles.logoBox}>
      <SvgXml xml={statusLogoXml(status)} width={76} height={76 * STATUS_LOGO_ASPECT} />
    </View>
  );
}

// "What to do now" box shown inside the result card. Practical next steps
// per verdict — the app never opens the link, so this is the user's
// guidance for what to do with the message itself.
const NEXT_STEPS = {
  danger: {
    titleKey: 'dangerStepsTitle',
    steps: [
      { Icon: BanIcon, key: 'dangerStep1' },
      { Icon: LockIcon, key: 'dangerStep2' },
      { Icon: TrashIcon, key: 'dangerStep3' },
      { Icon: PhoneIcon, key: 'dangerStep4' },
    ],
    boxStyle: { backgroundColor: COLORS.dangerBg },
    titleColor: '#7A1C1C',
    iconColor: '#B3261E',
  },
  unknown: {
    titleKey: 'unknownStepsTitle',
    steps: [
      { Icon: LockIcon, key: 'unknownStep1' },
      { Icon: GlobeIcon, key: 'unknownStep2' },
      { Icon: PhoneIcon, key: 'unknownStep3' },
    ],
    boxStyle: { backgroundColor: COLORS.unknownBg, borderWidth: 1, borderColor: COLORS.unknownBorder },
    titleColor: '#5C3D08',
    iconColor: COLORS.unknown,
  },
};

function NextSteps({ status, t, rtl }) {
  const textAlign = rtl ? 'right' : 'left';
  const rowDir = rowDirection(rtl);

  if (status === 'safe') {
    return (
      <View style={[styles.noticeBox, { flexDirection: rowDir }]}>
        <ShieldIcon size={20} color={COLORS.textSecondary} strokeWidth={2.2} />
        <Text style={[styles.stepText, { textAlign }]}>{t.safeTip}</Text>
      </View>
    );
  }

  const config = NEXT_STEPS[status];
  if (!config) return null;

  return (
    <View style={[styles.stepsBox, config.boxStyle]}>
      <Text style={[styles.stepsTitle, { color: config.titleColor, textAlign }]} accessibilityRole="header">
        {t[config.titleKey]}
      </Text>
      {config.steps.map(({ Icon, key }) => (
        <View key={key} style={[styles.stepRow, { flexDirection: rowDir }]}>
          <View style={styles.stepIcon}>
            <Icon size={20} color={config.iconColor} strokeWidth={2.2} />
          </View>
          <Text style={[styles.stepText, { textAlign }]}>{t[key]}</Text>
        </View>
      ))}
    </View>
  );
}

// One message-level sentence per scam pattern the app found in the text
// (flag key -> translation key).
const FLAG_TEXT_KEYS = {
  accountThreat: 'flagAccountThreat',
  paymentDetails: 'flagPaymentDetails',
  otpRequest: 'flagOtpRequest',
  parcelHeld: 'flagParcelHeld',
  refund: 'flagRefund',
  debtOrFine: 'flagDebtOrFine',
  prize: 'flagPrize',
  urgency: 'flagUrgency',
};

// "Why", one plain sentence per finding: first what the message itself
// gives away (impersonation, scam wording -- found on the device), then
// what the server found in the link. Text, not colour, carries it.
function WhyList({ check, message, t, rtl, lang }) {
  const textAlign = rtl ? 'right' : 'left';
  const messageItems = [];
  if (check && check.entityMismatch) {
    const name = entityName(check.entityMismatch, lang);
    if (name) messageItems.push(t.entityMismatch(name));
  }
  for (const f of (message && message.messageFlags) || []) {
    if (FLAG_TEXT_KEYS[f]) messageItems.push(t[FLAG_TEXT_KEYS[f]]);
  }
  const linkItems = check && Array.isArray(check.reasons) ? check.reasons.filter(Boolean) : [];
  if (!messageItems.length && !linkItems.length) return null;
  const section = (title, items, key) =>
    items.length ? (
      <View key={key} style={styles.whySection}>
        <Text style={[styles.whyTitle, { textAlign }]} accessibilityRole="header">{title}</Text>
        {items.map((text, i) => (
          <View key={i} style={[styles.whyRow, { flexDirection: rowDirection(rtl) }]}>
            <Text style={styles.whyBullet} importantForAccessibility="no" accessibilityElementsHidden>•</Text>
            <Text style={[styles.whyText, { textAlign }]}>{text}</Text>
          </View>
        ))}
      </View>
    ) : null;
  return (
    <View style={styles.whyBox}>
      {section(t.messageWhyTitle, messageItems, 'm')}
      {section(messageItems.length ? t.linkWhyTitle : t.whyTitle, linkItems, 'l')}
    </View>
  );
}

function ResultCard({ status, url, details, check, message, lang, t, rtl, onReset }) {
  const palette = paletteFor(status);
  const title = statusA11yLabel(status, t);
  // With a structured answer the reasons go in the list below, and the
  // subtitle is the short, plain line for the verdict.
  const structured = !!check && Array.isArray(check.reasons);
  const fallbackSubtitle = status === 'safe' ? t.safeSubtitle(ltrIsolate(hostnameOf(url))) : status === 'danger' ? t.dangerSubtitle : t.unknownSubtitle;
  const subtitle = structured && status !== 'safe' ? fallbackSubtitle : (details || fallbackSubtitle);

  return (
    <View style={[styles.resultCard, { borderColor: palette.border }]}>
      <View
        style={[styles.resultIconCircle, { backgroundColor: palette.bg }]}
        accessible
        accessibilityRole="image"
        accessibilityLabel={title}
      >
        <StatusIcon status={status} size={30} />
      </View>
      <Text style={styles.resultTitle} accessibilityLiveRegion="polite">{title}</Text>
      <Text style={styles.resultSubtitle} accessibilityLiveRegion="polite">{subtitle}</Text>
      {status !== 'safe' && <WhyList check={check} message={message} t={t} rtl={rtl} lang={lang} />}
      <NextSteps status={status} t={t} rtl={rtl} />
      <TouchableOpacity
        style={styles.resultBtnOutline}
        onPress={onReset}
        accessibilityRole="button"
        accessibilityLabel={t.checkAnotherBtn}
      >
        <Text style={styles.resultBtnOutlineText}>{t.checkAnotherBtn}</Text>
      </TouchableOpacity>
    </View>
  );
}

// Why a check ended in the error state: no answer at all (network down or
// timed out), the server refused for rate limiting, or the server failed.
function errorSubtitleFor(check, t) {
  if (check.errorKind === 'rateLimited') return check.details || t.rateLimitedSubtitle;
  if (check.errorKind === 'server') return t.serverErrorSubtitle;
  return t.offlineSubtitle;
}

function RetryButton({ t, rtl, onRetry }) {
  return (
    <TouchableOpacity
      style={styles.retryBtn}
      onPress={onRetry}
      activeOpacity={0.85}
      accessibilityRole="button"
      accessibilityLabel={t.retryBtn}
    >
      <LinearGradient
        colors={[COLORS.accent, COLORS.accentDark]}
        start={{ x: 0, y: 0 }}
        end={{ x: 1, y: 1 }}
        style={[styles.retryBtnInner, { flexDirection: rowDirection(rtl) }]}
      >
        <RetryIcon size={18} color="#fff" />
        <Text style={styles.checkBtnText}>{t.retryBtn}</Text>
      </LinearGradient>
    </TouchableOpacity>
  );
}

// The link couldn't be checked at all. Deliberately not a verdict: neutral
// colors, says plainly the link was NOT checked, and offers a retry.
function ErrorCard({ check, t, rtl, onRetry, onCancel }) {
  const isOffline = check.errorKind !== 'rateLimited' && check.errorKind !== 'server';
  return (
    <View style={[styles.resultCard, { borderColor: COLORS.border }]}>
      <View
        style={[styles.resultIconCircle, { backgroundColor: COLORS.bg }]}
        accessible
        accessibilityRole="image"
        accessibilityLabel={t.a11yNotChecked}
      >
        {isOffline ? (
          <WifiOffIcon size={30} color={COLORS.textSecondary} />
        ) : (
          <InfoIcon size={30} color={COLORS.textSecondary} />
        )}
      </View>
      <Text style={styles.resultTitle} accessibilityLiveRegion="assertive">{t.offlineTitle}</Text>
      <Text style={styles.resultSubtitle}>{errorSubtitleFor(check, t)}</Text>
      <View style={[styles.noticeBox, { flexDirection: rowDirection(rtl) }]}>
        <InfoIcon size={20} color={COLORS.textSecondary} />
        <Text style={[styles.stepText, { textAlign: rtl ? 'right' : 'left' }]}>
          <Text style={styles.boldText}>{t.offlineNotCheckedBold}</Text>
          {t.offlineNotCheckedRest}
        </Text>
      </View>
      <RetryButton t={t} rtl={rtl} onRetry={onRetry} />
      <TouchableOpacity
        style={[styles.resultBtnOutline, styles.cancelBtn]}
        onPress={onCancel}
        accessibilityRole="button"
        accessibilityLabel={t.cancelBtn}
      >
        <Text style={styles.resultBtnOutlineText}>{t.cancelBtn}</Text>
      </TouchableOpacity>
    </View>
  );
}

function MultiResultCard({ checks, overallStatus, message, lang, t, rtl, onReset, onRetry }) {
  const palette = paletteFor(overallStatus === 'loading' ? 'unknown' : overallStatus);
  const caption =
    overallStatus === 'danger' ? t.multiDanger
    : overallStatus === 'unknown' ? t.multiUnknown
    : overallStatus === 'safe' ? t.multiSafe
    : '';
  const hasUnchecked = checks.some((c) => c.status === 'error');

  return (
    <View style={[styles.resultCard, { borderColor: palette.border }]}>
      <Text style={styles.multiCaption} accessibilityLiveRegion="polite">{t.multiFoundCount(checks.length)}</Text>
      {!!caption && <Text style={styles.resultSubtitle} accessibilityLiveRegion="polite">{caption}</Text>}
      <View style={styles.linksList}>
        {checks.map((c, idx) => (
          <View key={`${idx}-${c.url}`} style={[styles.linkRow, { flexDirection: rowDirection(rtl) }]}>
            <View
              style={styles.linkRowIconCircle}
              accessible
              accessibilityRole="image"
              accessibilityLabel={statusA11yLabel(c.status, t)}
            >
              {c.status === 'loading' ? (
                <ActivityIndicator size="small" color={COLORS.accent} />
              ) : (
                <StatusIcon status={c.status} size={16} />
              )}
            </View>
            <View style={styles.linkRowTextBlock}>
              <Text style={[styles.linkRowUrl, { textAlign: rtl ? 'right' : 'left' }]} numberOfLines={1}>
                {c.url}
              </Text>
              {(c.status === 'danger' || c.status === 'unknown') && !!(c.entityMismatch || c.details) && (
                <Text style={[styles.linkRowDetails, { textAlign: rtl ? 'right' : 'left' }]} numberOfLines={3}>
                  {c.entityMismatch && entityName(c.entityMismatch, lang)
                    ? t.entityMismatch(entityName(c.entityMismatch, lang))
                    : Array.isArray(c.reasons) && c.reasons.length ? c.reasons.join(' · ') : c.details}
                </Text>
              )}
              {c.status === 'error' && (
                <Text style={[styles.linkRowDetails, { textAlign: rtl ? 'right' : 'left' }]} numberOfLines={2}>
                  {t.a11yNotChecked}
                </Text>
              )}
            </View>
          </View>
        ))}
      </View>
      {overallStatus !== 'loading' && overallStatus !== 'safe' && message && message.messageFlags.length > 0 && (
        <WhyList check={null} message={message} t={t} rtl={rtl} lang={lang} />
      )}
      {overallStatus !== 'loading' && <NextSteps status={overallStatus} t={t} rtl={rtl} />}
      {hasUnchecked && overallStatus !== 'loading' && <RetryButton t={t} rtl={rtl} onRetry={onRetry} />}
      <TouchableOpacity
        style={[styles.resultBtnOutline, hasUnchecked && styles.cancelBtn]}
        onPress={onReset}
        accessibilityRole="button"
        accessibilityLabel={t.checkAnotherBtn}
      >
        <Text style={styles.resultBtnOutlineText}>{t.checkAnotherBtn}</Text>
      </TouchableOpacity>
    </View>
  );
}

function Chip({ Icon, label }) {
  return (
    <View style={styles.chip}>
      <View style={styles.chipIconCircle}>
        <Icon size={18} color={COLORS.accent} />
      </View>
      <Text style={styles.chipLabel}>{label}</Text>
    </View>
  );
}

export default function LinkCheckerScreen({ sharedText, onSharedTextHandled }) {
  const [lang, setLang] = useState(() =>
    getDeviceDefaultLanguage(Localization.getLocales ? Localization.getLocales() : [])
  );
  const [langPickerVisible, setLangPickerVisible] = useState(false);
  const [menuVisible, setMenuVisible] = useState(false);
  const [iosHelpVisible, setIosHelpVisible] = useState(false);
  const [termsVisible, setTermsVisible] = useState(false);
  const t = STRINGS[lang];
  const rtl = isRTL(lang);
  const { text: termsBody, isFallback: termsIsFallback } = getTermsBody(lang);
  const termsBodyIsRTL = termsIsFallback ? true : rtl;

  useEffect(() => applyDocumentDirection(lang), [lang]);

  const [link, setLink] = useState('');
  // One entry per link found in the pasted text. Each entry's status is
  // pending | loading | safe | danger | unknown | error. An 'error' entry
  // (couldn't be checked) also carries errorKind: offline | server | rateLimited.
  const [checks, setChecks] = useState([]);
  const [overallStatus, setOverallStatus] = useState('idle'); // idle | loading | safe | danger | unknown | error
  const requestSeqRef = useRef(0);
  // What analyzeMessage() found in the last pasted/shared text, and the
  // links-only string the input shows afterwards: re-checking that string
  // ("check again", retry) reuses the analysis instead of losing it.
  const [messageInfo, setMessageInfo] = useState(null);
  const lastAnalysisRef = useRef({ shown: null, analysis: null });

  // Finds every link in the pasted text and checks them one after another
  // (not in parallel) against the backend. The result escalates to
  // "danger" the moment a dangerous link turns up — it doesn't wait for
  // the whole batch — while the rest keep checking in the background so
  // you can see exactly which link(s) triggered it.
  // One backend call. Anything other than a well-formed 2xx answer —
  // no network, a timeout, 429, 5xx — is an 'error' (not checked), never a
  // verdict.
  const checkOne = useCallback(async (url, analysis) => {
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS) : null;
    let response;
    try {
      response = await fetch(API_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(APP_SECRET ? { 'x-app-secret': APP_SECRET } : {}),
        },
        // Only identifiers derived on the device, never the message text.
        body: JSON.stringify({
          link: url,
          lang,
          ...(analysis && analysis.claimedEntities.length ? { claimedEntities: analysis.claimedEntities } : {}),
          ...(analysis && analysis.messageFlags.length ? { messageFlags: analysis.messageFlags } : {}),
        }),
        ...(controller ? { signal: controller.signal } : {}),
      });
    } catch (err) {
      if (timer) clearTimeout(timer);
      // Our own timeout aborts with AbortError — the network may well be up,
      // so say the server didn't answer rather than "no internet".
      const kind = err && err.name === 'AbortError' ? 'server' : 'offline';
      return { status: 'error', errorKind: kind, details: '' };
    }

    try {
      const data = await response.json().catch(() => null);
      if (response.status === 429) {
        return { status: 'error', errorKind: 'rateLimited', details: (data && data.details) || '' };
      }
      if (!response.ok || !data) return { status: 'error', errorKind: 'server', details: '' };
      const s = ['safe', 'danger', 'unknown'].includes(data.status) ? data.status : 'unknown';
      return {
        status: s,
        details: data.details || '',
        reasons: Array.isArray(data.reasons) ? data.reasons.filter((x) => typeof x === 'string') : null,
        entityMismatch: typeof data.entityMismatch === 'string' ? data.entityMismatch : null,
      };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }, [lang]);

  const runCheck = useCallback(async (rawText, { reuseAnalysis = false } = {}) => {
    const urls = extractUrls(rawText);
    if (!urls.length) return;
    const seq = ++requestSeqRef.current;

    // Read the message itself here, on the device (see messageAnalysis.js).
    const previous = lastAnalysisRef.current;
    const analysis = reuseAnalysis && previous.shown !== null && rawText === previous.shown && previous.analysis
      ? previous.analysis
      : analyzeMessage(rawText);
    const shown = urls.length === 1 ? urls[0] : urls.join(', ');
    lastAnalysisRef.current = { shown, analysis };
    setMessageInfo(analysis);

    setLink(shown);
    setChecks(urls.map((url) => ({ url, status: 'pending', details: '' })));
    setOverallStatus('loading');

    let worst = 'safe';

    for (let i = 0; i < urls.length; i++) {
      if (seq !== requestSeqRef.current) return; // a newer check superseded this run

      setChecks((prev) => prev.map((c, idx) => (idx === i ? { ...c, status: 'loading' } : c)));

      const result = await checkOne(urls[i], analysis);

      if (seq !== requestSeqRef.current) return;

      setChecks((prev) => prev.map((c, idx) => (idx === i ? { url: urls[i], ...result } : c)));

      // Escalate mid-run only to a real warning; "couldn't check" waits for
      // the end, since a later link may still turn out suspicious.
      const before = worst;
      worst = worstOf(worst, result.status);
      if (worst !== before && worst !== 'error') setOverallStatus(worst);
    }

    if (seq === requestSeqRef.current) setOverallStatus(worst);
  }, [checkOne]);

  // Android "Share" into the app (e.g. selecting text in Messages/WhatsApp
  // → Share → Verify) lands here: App.js hands us the raw shared text via
  // this prop, and we run it through the exact same extractUrls()+runCheck()
  // pipeline as manual paste — no separate logic for the share-intent path.
  useEffect(() => {
    if (sharedText) {
      runCheck(sharedText);
      onSharedTextHandled && onSharedTextHandled();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sharedText]);

  // Same limitation as on the web: there's no API for a regular app to
  // silently read the last SMS on either iOS or Android (by design, for
  // privacy). This reads the clipboard instead — copy the link first
  // (long-press → Copy in Messages/Mail), then tap this button.
  const handleAutoPaste = useCallback(async () => {
    let text;
    try {
      text = await Clipboard.getStringAsync();
    } catch (err) {
      return; // clipboard permission denied (e.g. in the browser) — nothing to check
    }
    if (text && text.trim()) runCheck(text);
  }, [runCheck]);

  // "Check again" / retry on the links the input now shows: keep what was
  // read from the original message. Any new paste, share or edit starts over.
  const handleCheckPress = useCallback(() => runCheck(link, { reuseAnalysis: true }), [runCheck, link]);
  const handleChangeText = useCallback((value) => {
    setLink(value);
    if (value !== lastAnalysisRef.current.shown) lastAnalysisRef.current = { shown: null, analysis: null };
  }, []);

  const handleClear = useCallback(() => {
    requestSeqRef.current++; // invalidate any in-flight check
    setLink('');
    setChecks([]);
    setOverallStatus('idle');
    setMessageInfo(null);
    lastAnalysisRef.current = { shown: null, analysis: null };
  }, []);

  const handleSelectLanguage = useCallback((code) => {
    setLang(code);
    setLangPickerVisible(false);
  }, []);

  const handleAndroidDownload = useCallback(() => {
    Linking.openURL(APK_URL);
  }, []);

  const handleOpenPrivacy = useCallback(() => {
    Linking.openURL(privacyUrlFor(lang));
  }, [lang]);

  const handleIosContinue = useCallback(() => {
    setIosHelpVisible(false);
    Linking.openURL(WEB_APP_URL);
  }, []);

  const isBusy = overallStatus === 'loading';
  const isIdle = overallStatus === 'idle';
  const isError = overallStatus === 'error';
  const showSingleResult = checks.length === 1 && !isBusy && !isIdle && !isError;
  const showSingleError = checks.length === 1 && isError;
  const showMultiResult = checks.length > 1;
  const checkButtonLabel = isBusy ? t.checkBtnBusy : isIdle ? t.checkBtnIdle : t.checkBtnAgain;
  // While a check is running we haven't reached a verdict yet, so the theme
  // stays neutral rather than flashing to the previous result's color.
  const visualStatus = isBusy ? 'idle' : overallStatus;
  const theme = themeFor(visualStatus);

  return (
    <LinearGradient
      colors={theme.bg}
      style={[styles.container, Platform.OS === 'web' ? styles.webFill : null]}
    >
      <SafeAreaView style={[styles.safe, Platform.OS === 'web' ? styles.webFill : null]}>
        <ScrollView contentContainerStyle={styles.scrollContent} keyboardShouldPersistTaps="handled">
          <TouchableOpacity
            style={[styles.menuBtn, { backgroundColor: theme.cornerBg, borderColor: theme.cornerBorder }]}
            onPress={() => setMenuVisible(true)}
            accessibilityRole="button"
            accessibilityLabel={t.menuButtonA11y}
            hitSlop={{ top: 8, bottom: 8, left: 8, right: 8 }}
          >
            <MenuIcon size={18} color={theme.cornerIcon} />
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.langBtn, { backgroundColor: theme.cornerBg, borderColor: theme.cornerBorder }]}
            onPress={() => setLangPickerVisible(true)}
            accessibilityRole="button"
            accessibilityLabel={t.languageButtonA11y}
            hitSlop={{ top: 8, bottom: 8, left: 8, right: 8 }}
          >
            <GlobeIcon size={18} color={theme.cornerIcon} />
          </TouchableOpacity>

          <LogoBadge status={visualStatus} />
          <Text style={[styles.appName, { color: theme.titleColor }]}>{t.appName}</Text>
          <Text style={[styles.tagline, { color: theme.taglineColor }]}>{t.tagline}</Text>

          <View style={[styles.inputRow, { flexDirection: rowDirection(rtl) }]}>
            <View style={styles.inputIcon}>
              <LinkLogoIcon size={18} color={theme.inputIcon} />
            </View>
            <TextInput
              style={[
                styles.input,
                // A link reads left-to-right; a pasted Hebrew/Arabic message
                // must read right-to-left.
                { textAlign: rtl ? 'right' : 'left', writingDirection: /[\u0590-\u05FF\u0600-\u06FF]/.test(link) ? 'rtl' : 'ltr' },
              ]}
              value={link}
              onChangeText={handleChangeText}
              placeholder={t.placeholder}
              placeholderTextColor="#6B7088"
              autoCapitalize="none"
              autoCorrect={false}
              multiline
              editable={!isBusy}
              accessibilityLabel={t.linkInputA11y}
              accessibilityHint={t.messagePrivacyNote}
            />
            {!!link && (
              <TouchableOpacity
                style={styles.clearBtn}
                onPress={handleClear}
                accessibilityRole="button"
                accessibilityLabel={t.clearA11y}
                hitSlop={{ top: 6, bottom: 6, left: 6, right: 6 }}
              >
                <Text style={styles.clearBtnText}>×</Text>
              </TouchableOpacity>
            )}
          </View>

          {!isError && (
            <TouchableOpacity
              style={styles.checkBtn}
              onPress={handleCheckPress}
              disabled={isBusy || !link.trim()}
              activeOpacity={0.85}
              accessibilityRole="button"
              accessibilityLabel={checkButtonLabel}
            >
              <LinearGradient
                colors={isBusy ? [COLORS.busy, COLORS.busy] : theme.buttonGradient}
                start={{ x: 0, y: 0 }}
                end={{ x: 1, y: 1 }}
                style={[styles.checkBtnInner, { flexDirection: rowDirection(rtl) }]}
              >
                {isBusy ? <ActivityIndicator size="small" color="#fff" /> : <SearchIcon size={17} color="#fff" />}
                <Text style={styles.checkBtnText}>{checkButtonLabel}</Text>
              </LinearGradient>
            </TouchableOpacity>
          )}

          {isIdle && <Text style={[styles.privacyNote, { color: theme.taglineColor }]}>{t.messagePrivacyNote}</Text>}

          {isBusy && <Text style={styles.checkingHint}>{t.checkingHint}</Text>}

          {showSingleResult && (
            <ResultCard
              status={overallStatus}
              url={checks[0].url}
              details={checks[0].details}
              check={checks[0]}
              message={messageInfo}
              lang={lang}
              t={t}
              rtl={rtl}
              onReset={handleClear}
            />
          )}

          {showSingleError && (
            <ErrorCard check={checks[0]} t={t} rtl={rtl} onRetry={handleCheckPress} onCancel={handleClear} />
          )}

          {showMultiResult && (
            <MultiResultCard
              checks={checks}
              overallStatus={overallStatus}
              message={messageInfo}
              lang={lang}
              t={t}
              rtl={rtl}
              onReset={handleClear}
              onRetry={handleCheckPress}
            />
          )}

          {isIdle && (
            <>
              <View style={styles.dividerRow}>
                <View style={styles.dividerLine} />
                <Text style={styles.dividerText}>{t.orDivider}</Text>
                <View style={styles.dividerLine} />
              </View>

              <TouchableOpacity
                style={[styles.pasteBtn, { flexDirection: rowDirection(rtl) }]}
                onPress={handleAutoPaste}
                accessibilityRole="button"
                accessibilityLabel={t.autoPasteA11y}
              >
                <ClipboardIcon size={14} color={COLORS.accent} />
                <Text style={styles.pasteBtnText}>{t.autoPasteBtn}</Text>
              </TouchableOpacity>

              <View style={styles.chipsRow}>
                <Chip Icon={ShieldIcon} label={t.chipSecure} />
                <Chip Icon={BoltIcon} label={t.chipFast} />
                <Chip Icon={SearchAdvancedIcon} label={t.chipAdvanced} />
              </View>
            </>
          )}

          <Text style={[styles.footer, { color: theme.taglineColor }]}>{t.footer}</Text>
          <View style={[styles.legalLinksRow, { flexDirection: rowDirection(rtl) }]}>
            <TouchableOpacity
              onPress={() => setTermsVisible(true)}
              accessibilityRole="button"
              accessibilityLabel={t.termsFooterLink}
            >
              <Text style={[styles.termsLink, { color: theme.titleColor }]}>{t.termsFooterLink}</Text>
            </TouchableOpacity>
            <Text style={[styles.termsLink, { color: theme.titleColor }]}>·</Text>
            <TouchableOpacity
              onPress={handleOpenPrivacy}
              accessibilityRole="button"
              accessibilityLabel={t.privacyPolicyLink}
            >
              <Text style={[styles.termsLink, { color: theme.titleColor }]}>{t.privacyPolicyLink}</Text>
            </TouchableOpacity>
          </View>
        </ScrollView>

        <Modal visible={menuVisible} transparent onRequestClose={() => setMenuVisible(false)}>
          <View style={[styles.drawerRoot, { flexDirection: fixedRowDirection(rtl) }]}>
            <View style={styles.drawerPanel}>
              <View style={[styles.drawerHeader, { flexDirection: rowDirection(rtl) }]}>
                <Text style={styles.drawerTitle}>{t.downloadTitle}</Text>
                <TouchableOpacity
                  onPress={() => setMenuVisible(false)}
                  style={styles.drawerClose}
                  accessibilityRole="button"
                  accessibilityLabel={t.closeA11y}
                  hitSlop={{ top: 8, bottom: 8, left: 8, right: 8 }}
                >
                  <Text style={styles.drawerCloseText}>×</Text>
                </TouchableOpacity>
              </View>

              <TouchableOpacity
                style={[styles.drawerRow, { flexDirection: rowDirection(rtl) }]}
                onPress={() => {
                  setMenuVisible(false);
                  setIosHelpVisible(true);
                }}
                accessibilityRole="button"
                accessibilityLabel={t.iosDownloadBtn}
              >
                <View style={styles.drawerRowIcon}>
                  <AppleIcon size={20} color={COLORS.text} />
                </View>
                <Text style={styles.drawerRowText}>{t.iosDownloadBtn}</Text>
              </TouchableOpacity>

              <TouchableOpacity
                style={[styles.drawerRow, { flexDirection: rowDirection(rtl) }]}
                onPress={() => {
                  setMenuVisible(false);
                  handleAndroidDownload();
                }}
                accessibilityRole="button"
                accessibilityLabel={t.androidDownloadBtn}
              >
                <View style={styles.drawerRowIcon}>
                  <AndroidIcon size={20} color={COLORS.text} />
                </View>
                <Text style={styles.drawerRowText}>{t.androidDownloadBtn}</Text>
              </TouchableOpacity>

              <TouchableOpacity
                style={[styles.drawerRow, { flexDirection: rowDirection(rtl) }]}
                onPress={() => {
                  setMenuVisible(false);
                  handleOpenPrivacy();
                }}
                accessibilityRole="button"
                accessibilityLabel={t.privacyPolicyLink}
              >
                <View style={styles.drawerRowIcon}>
                  <ShieldIcon size={20} color={COLORS.text} />
                </View>
                <Text style={styles.drawerRowText}>{t.privacyPolicyLink}</Text>
              </TouchableOpacity>
            </View>
            <Pressable style={styles.drawerBackdrop} onPress={() => setMenuVisible(false)} />
          </View>
        </Modal>

        <Modal
          visible={langPickerVisible}
          transparent
          onRequestClose={() => setLangPickerVisible(false)}
        >
          <Pressable style={styles.modalBackdrop} onPress={() => setLangPickerVisible(false)}>
            <Pressable style={styles.langCard} onPress={() => {}}>
              <Text style={styles.langCardTitle}>{t.languagePickerTitle}</Text>
              {LANGUAGES.map((l) => (
                <TouchableOpacity
                  key={l.code}
                  style={[styles.langRow, { flexDirection: rowDirection(rtl) }]}
                  onPress={() => handleSelectLanguage(l.code)}
                  accessibilityRole="button"
                  accessibilityLabel={l.name}
                  accessibilityState={{ selected: l.code === lang }}
                >
                  <Text style={styles.langFlag}>{l.flag}</Text>
                  <Text
                    style={[
                      styles.langName,
                      { textAlign: rtl ? 'right' : 'left', writingDirection: l.rtl ? 'rtl' : 'ltr' },
                      l.code === lang && styles.langNameActive,
                    ]}
                  >
                    {l.name}
                  </Text>
                  {l.code === lang && <Text style={styles.langCheck}>✓</Text>}
                </TouchableOpacity>
              ))}
            </Pressable>
          </Pressable>
        </Modal>

        <Modal
          visible={iosHelpVisible}
          transparent
          onRequestClose={() => setIosHelpVisible(false)}
        >
          <Pressable style={styles.modalBackdrop} onPress={() => setIosHelpVisible(false)}>
            <Pressable style={styles.helpCard} onPress={() => {}}>
              <Text style={styles.helpTitle}>{t.iosHelpTitle}</Text>
              {t.iosHelpSteps.map((step, i) => (
                <View key={i} style={[styles.helpStepRow, { flexDirection: rowDirection(rtl) }]}>
                  <View style={styles.helpStepNumber}>
                    <Text style={styles.helpStepNumberText}>{i + 1}</Text>
                  </View>
                  <Text style={[styles.helpStepText, { textAlign: rtl ? 'right' : 'left' }]}>{step}</Text>
                </View>
              ))}
              <View style={[styles.helpActions, { flexDirection: rowDirection(rtl) }]}>
                <TouchableOpacity
                  style={styles.resultBtnSecondary}
                  onPress={() => setIosHelpVisible(false)}
                  accessibilityRole="button"
                  accessibilityLabel={t.iosHelpCancelBtn}
                >
                  <Text style={styles.resultBtnSecondaryText}>{t.iosHelpCancelBtn}</Text>
                </TouchableOpacity>
                <TouchableOpacity
                  style={[styles.resultBtnPrimary, { backgroundColor: COLORS.accent }]}
                  onPress={handleIosContinue}
                  accessibilityRole="button"
                  accessibilityLabel={t.iosHelpContinueBtn}
                >
                  <Text style={styles.resultBtnPrimaryText}>{t.iosHelpContinueBtn}</Text>
                </TouchableOpacity>
              </View>
            </Pressable>
          </Pressable>
        </Modal>

        <Modal visible={termsVisible} transparent onRequestClose={() => setTermsVisible(false)}>
          <Pressable style={styles.modalBackdrop} onPress={() => setTermsVisible(false)}>
            <Pressable style={styles.termsCard} onPress={() => {}}>
              <View style={[styles.termsCardHeader, { flexDirection: rowDirection(rtl) }]}>
                <Text style={styles.termsCardTitle}>{t.termsTitle}</Text>
                <TouchableOpacity
                  onPress={() => setTermsVisible(false)}
                  style={styles.drawerClose}
                  accessibilityRole="button"
                  accessibilityLabel={t.closeA11y}
                  hitSlop={{ top: 8, bottom: 8, left: 8, right: 8 }}
                >
                  <Text style={styles.drawerCloseText}>×</Text>
                </TouchableOpacity>
              </View>
              <Text style={[styles.termsUpdated, { textAlign: rtl ? 'right' : 'left' }]}>
                {t.termsUpdatedLabel(TERMS_UPDATED_DATE)}
              </Text>
              {termsIsFallback && (
                <Text style={[styles.fallbackNotice, { textAlign: rtl ? 'right' : 'left' }]}>
                  {t.termsFallbackNotice}
                </Text>
              )}
              <ScrollView style={styles.termsScroll}>
                <Text
                  style={[
                    styles.termsBody,
                    termsBodyIsRTL
                      ? { textAlign: 'right', writingDirection: 'rtl' }
                      : { textAlign: 'left', writingDirection: 'ltr' },
                  ]}
                >
                  {termsBody}
                </Text>
              </ScrollView>
              <TouchableOpacity
                style={[styles.resultBtnSecondary, styles.resultBtnFull]}
                onPress={() => setTermsVisible(false)}
                accessibilityRole="button"
                accessibilityLabel={t.termsCloseBtn}
              >
                <Text style={styles.resultBtnSecondaryText}>{t.termsCloseBtn}</Text>
              </TouchableOpacity>
            </Pressable>
          </Pressable>
        </Modal>
      </SafeAreaView>
    </LinearGradient>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: COLORS.bg },
  webFill: { minHeight: '100vh' },
  safe: { flex: 1 },
  scrollContent: {
    flexGrow: 1,
    alignItems: 'center',
    paddingHorizontal: 22,
    paddingTop: 26,
    paddingBottom: 24,
  },
  langBtn: {
    position: 'absolute',
    top: 8,
    right: 4,
    width: 38,
    height: 38,
    borderRadius: 19,
    backgroundColor: COLORS.surface,
    borderWidth: 1,
    borderColor: COLORS.border,
    alignItems: 'center',
    justifyContent: 'center',
    shadowColor: '#000',
    shadowOpacity: 0.06,
    shadowRadius: 3,
    shadowOffset: { width: 0, height: 1 },
    elevation: 2,
    zIndex: 10,
  },
  menuBtn: {
    position: 'absolute',
    top: 8,
    left: 4,
    width: 38,
    height: 38,
    borderRadius: 19,
    backgroundColor: COLORS.surface,
    borderWidth: 1,
    borderColor: COLORS.border,
    alignItems: 'center',
    justifyContent: 'center',
    shadowColor: '#000',
    shadowOpacity: 0.06,
    shadowRadius: 3,
    shadowOffset: { width: 0, height: 1 },
    elevation: 2,
    zIndex: 10,
  },
  modalBackdrop: { flex: 1, backgroundColor: 'rgba(0,0,0,0.35)' },
  langCard: {
    position: 'absolute',
    top: 56,
    right: 16,
    minWidth: 190,
    backgroundColor: COLORS.surface,
    borderRadius: 16,
    paddingVertical: 10,
    paddingHorizontal: 6,
    shadowColor: '#000', shadowOpacity: 0.25, shadowRadius: 16, shadowOffset: { width: 0, height: 8 },
    elevation: 10,
  },
  langCardTitle: {
    fontSize: 12, fontWeight: '700', color: COLORS.textSecondary,
    textTransform: 'uppercase', letterSpacing: 1,
    paddingHorizontal: 12, paddingBottom: 6,
  },
  langRow: {
    flexDirection: 'row', alignItems: 'center', gap: 10,
    paddingVertical: 10, paddingHorizontal: 12, borderRadius: 10,
  },
  langFlag: { fontSize: 20 },
  langName: { flex: 1, fontSize: 15, color: COLORS.text },
  langNameActive: { fontWeight: '700', color: COLORS.accent },
  langCheck: { fontSize: 15, color: COLORS.accent },
  logoBox: {
    width: 76, height: 76,
    marginTop: 8,
    alignItems: 'center', justifyContent: 'center',
  },
  logoPlainTile: {
    width: 76, height: 76, borderRadius: 20, backgroundColor: COLORS.accent,
    alignItems: 'center', justifyContent: 'center',
  },
  appName: { marginTop: 14, fontSize: 27, fontWeight: '800', letterSpacing: -0.5, color: COLORS.text },
  tagline: { marginTop: 4, fontSize: 14, color: COLORS.textSecondary },
  inputRow: {
    width: '100%', maxWidth: 420, marginTop: 26,
    flexDirection: 'row', alignItems: 'center', gap: 10,
    backgroundColor: COLORS.surface, borderWidth: 1, borderColor: COLORS.border,
    borderRadius: 16, paddingHorizontal: 16, minHeight: 52,
  },
  inputIcon: { flexShrink: 0 },
  // The value is a URL: always laid out left-to-right, aligned by language.
  input: { flex: 1, fontSize: 15, color: COLORS.text, writingDirection: 'ltr', maxHeight: 120, paddingVertical: 14 },
  privacyNote: { width: '100%', maxWidth: 420, marginTop: 8, fontSize: 13, lineHeight: 18, textAlign: 'center' },
  whyBox: { width: '100%', marginTop: 14, borderRadius: 14, backgroundColor: COLORS.neutralBg, paddingVertical: 12, paddingHorizontal: 14 },
  whySection: { marginBottom: 4 },
  whyTitle: { fontSize: 15, fontWeight: '700', color: COLORS.text, marginBottom: 6 },
  whyRow: { alignItems: 'flex-start', gap: 8, marginBottom: 6 },
  whyBullet: { fontSize: 15, lineHeight: 22, color: COLORS.textSecondary },
  whyText: { flex: 1, fontSize: 15, lineHeight: 22, color: COLORS.text },
  clearBtn: {
    width: 32, height: 32, borderRadius: 16,
    backgroundColor: 'rgba(20,20,40,0.06)', alignItems: 'center', justifyContent: 'center',
  },
  clearBtnText: { fontSize: 18, color: COLORS.textSecondary },
  checkBtn: {
    width: '100%', maxWidth: 420, marginTop: 12, borderRadius: 16, overflow: 'hidden',
    shadowColor: '#28378C', shadowOpacity: 0.22, shadowRadius: 12, shadowOffset: { width: 0, height: 6 },
    elevation: 4,
  },
  checkBtnInner: {
    minHeight: 52, alignItems: 'center', justifyContent: 'center', gap: 10,
  },
  checkBtnText: { color: '#fff', fontSize: 17, fontWeight: '700' },
  checkingHint: { marginTop: 14, fontSize: 13, color: COLORS.textSecondary, textAlign: 'center' },
  resultCard: {
    width: '100%', maxWidth: 420, marginTop: 18,
    backgroundColor: COLORS.surface, borderWidth: 1, borderRadius: 20,
    paddingTop: 22, paddingHorizontal: 18, paddingBottom: 18, alignItems: 'center',
  },
  resultIconCircle: {
    width: 64, height: 64, borderRadius: 32, alignItems: 'center', justifyContent: 'center',
  },
  resultTitle: {
    marginTop: 12, fontSize: 22, lineHeight: 28, fontWeight: '800', color: COLORS.text, textAlign: 'center',
  },
  resultSubtitle: { marginTop: 6, fontSize: 15, lineHeight: 22, color: COLORS.textSecondary, textAlign: 'center' },
  resultBtnOutline: {
    width: '100%', minHeight: 52, marginTop: 16, borderRadius: 14, borderWidth: 1.5,
    borderColor: COLORS.outlineBorder, backgroundColor: COLORS.surface,
    alignItems: 'center', justifyContent: 'center', paddingHorizontal: 12,
  },
  resultBtnOutlineText: { color: COLORS.text, fontSize: 16, fontWeight: '700', textAlign: 'center' },
  cancelBtn: { minHeight: 48, marginTop: 10 },
  retryBtn: { width: '100%', marginTop: 18, borderRadius: 14, overflow: 'hidden' },
  retryBtnInner: { minHeight: 52, alignItems: 'center', justifyContent: 'center', gap: 10, paddingHorizontal: 12 },
  stepsBox: {
    width: '100%', marginTop: 16, borderRadius: 14,
    paddingTop: 14, paddingHorizontal: 14, paddingBottom: 6,
  },
  stepsTitle: { fontSize: 15, fontWeight: '700', marginBottom: 8 },
  stepRow: { alignItems: 'flex-start', gap: 10, marginBottom: 10 },
  stepIcon: { flexShrink: 0, marginTop: 1 },
  stepText: { flex: 1, fontSize: 15, lineHeight: 22, color: COLORS.text },
  boldText: { fontWeight: '700' },
  noticeBox: {
    width: '100%', marginTop: 16, borderRadius: 14, backgroundColor: COLORS.neutralBg,
    paddingVertical: 12, paddingHorizontal: 14, alignItems: 'flex-start', gap: 10,
  },
  resultBtnSecondary: {
    flex: 1, minHeight: 44, borderRadius: 13, borderWidth: 1, borderColor: COLORS.border,
    backgroundColor: COLORS.surface, alignItems: 'center', justifyContent: 'center',
  },
  resultBtnSecondaryText: { color: COLORS.textSecondary, fontSize: 14, fontWeight: '600' },
  resultBtnPrimary: { flex: 1, minHeight: 44, borderRadius: 13, alignItems: 'center', justifyContent: 'center' },
  resultBtnPrimaryText: { color: '#fff', fontSize: 14, fontWeight: '700' },
  resultBtnFull: { width: '100%', marginTop: 4 },
  multiCaption: { fontSize: 13, fontWeight: '700', color: COLORS.text, textAlign: 'center' },
  linksList: { width: '100%', marginTop: 14 },
  linkRow: {
    alignItems: 'flex-start', backgroundColor: COLORS.bg, borderRadius: 14,
    padding: 10, marginBottom: 8,
  },
  linkRowIconCircle: {
    width: 30, height: 30, borderRadius: 15, backgroundColor: COLORS.surface,
    alignItems: 'center', justifyContent: 'center',
  },
  linkRowTextBlock: { flex: 1, marginHorizontal: 10 },
  linkRowUrl: { color: COLORS.text, fontSize: 14, fontWeight: '600', writingDirection: 'ltr' },
  linkRowDetails: { color: COLORS.textSecondary, fontSize: 13, marginTop: 4, lineHeight: 18 },
  dividerRow: { width: '100%', maxWidth: 420, flexDirection: 'row', alignItems: 'center', gap: 10, marginTop: 20 },
  dividerLine: { flex: 1, height: 1, backgroundColor: COLORS.border },
  dividerText: { fontSize: 12, color: COLORS.textSecondary },
  pasteBtn: {
    alignSelf: 'center', marginTop: 14, minHeight: 44, paddingHorizontal: 16, paddingVertical: 9,
    borderRadius: 18,
    borderWidth: 1.5, borderColor: COLORS.accent, backgroundColor: COLORS.surface,
    alignItems: 'center', justifyContent: 'center', gap: 7,
  },
  pasteBtnText: { color: COLORS.accent, fontSize: 14, fontWeight: '700' },
  chipsRow: { width: '100%', maxWidth: 420, flexDirection: 'row', marginTop: 24 },
  chip: { flex: 1, alignItems: 'center', gap: 8 },
  chipIconCircle: {
    width: 42, height: 42, borderRadius: 21, backgroundColor: COLORS.chipBg,
    alignItems: 'center', justifyContent: 'center',
  },
  chipLabel: { fontSize: 12.5, color: COLORS.textSecondary, fontWeight: '600', textAlign: 'center' },
  drawerRoot: { flex: 1, flexDirection: 'row' },
  drawerBackdrop: { flex: 1, backgroundColor: 'rgba(0,0,0,0.35)' },
  drawerPanel: {
    width: 270, maxWidth: '80%', height: '100%', backgroundColor: COLORS.surface,
    paddingTop: 50, paddingHorizontal: 18,
    shadowColor: '#000', shadowOpacity: 0.2, shadowRadius: 16, shadowOffset: { width: 4, height: 0 },
    elevation: 12,
  },
  drawerHeader: {
    alignItems: 'center', justifyContent: 'space-between', paddingBottom: 18,
    borderBottomWidth: 1, borderBottomColor: COLORS.border, marginBottom: 8,
  },
  drawerTitle: { fontSize: 16, fontWeight: '700', color: COLORS.text },
  drawerClose: {
    width: 28, height: 28, borderRadius: 14, backgroundColor: COLORS.bg,
    alignItems: 'center', justifyContent: 'center',
  },
  drawerCloseText: { fontSize: 16, color: COLORS.textSecondary },
  drawerRow: {
    alignItems: 'center', gap: 12, paddingVertical: 14,
    borderBottomWidth: 1, borderBottomColor: COLORS.border,
  },
  drawerRowIcon: {
    width: 36, height: 36, borderRadius: 18, backgroundColor: COLORS.chipBg,
    alignItems: 'center', justifyContent: 'center',
  },
  drawerRowText: { fontSize: 14.5, fontWeight: '600', color: COLORS.text },
  footer: {
    marginTop: 18, color: COLORS.textSecondary, fontSize: 12, textAlign: 'center', paddingHorizontal: 8,
  },
  legalLinksRow: {
    marginTop: 8, alignItems: 'center', justifyContent: 'center', gap: 8,
  },
  termsLink: {
    color: COLORS.accent, fontSize: 12, fontWeight: '600', textAlign: 'center',
  },
  termsCard: {
    position: 'absolute', top: '8%', bottom: '8%', left: 20, right: 20,
    backgroundColor: COLORS.surface, borderRadius: 18, padding: 22,
    shadowColor: '#000', shadowOpacity: 0.25, shadowRadius: 20, shadowOffset: { width: 0, height: 10 },
    elevation: 12,
  },
  termsCardHeader: { alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 },
  termsCardTitle: { flex: 1, fontSize: 16, fontWeight: '700', color: COLORS.text },
  termsUpdated: { fontSize: 12, color: COLORS.textSecondary, marginBottom: 4 },
  fallbackNotice: {
    fontSize: 12, color: COLORS.unknown, backgroundColor: COLORS.unknownBg,
    borderRadius: 8, paddingVertical: 6, paddingHorizontal: 10, marginTop: 6,
  },
  termsScroll: { flex: 1, marginTop: 10 },
  termsBody: { fontSize: 13.5, lineHeight: 21, color: COLORS.text, paddingBottom: 8 },
  helpCard: {
    position: 'absolute', top: '50%', left: 20, right: 20, marginTop: -180,
    backgroundColor: COLORS.surface, borderRadius: 18, padding: 22,
    shadowColor: '#000', shadowOpacity: 0.25, shadowRadius: 20, shadowOffset: { width: 0, height: 10 },
    elevation: 12,
  },
  helpTitle: { fontSize: 17, fontWeight: '700', color: COLORS.text, marginBottom: 16, textAlign: 'center' },
  helpStepRow: { alignItems: 'flex-start', gap: 10, marginBottom: 12 },
  helpStepNumber: {
    width: 22, height: 22, borderRadius: 11, backgroundColor: COLORS.chipBg,
    alignItems: 'center', justifyContent: 'center', marginTop: 1,
  },
  helpStepNumberText: { fontSize: 12, fontWeight: '700', color: COLORS.accent },
  helpStepText: { flex: 1, fontSize: 14, color: COLORS.text, lineHeight: 20 },
  helpActions: { gap: 10, marginTop: 8 },
});
