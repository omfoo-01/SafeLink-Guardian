/* SafeLink scam-text checker (UMD, runs fully offline, unit-tested).
 * Explains which rule fired. Three honest verdicts: "risky", "cant_tell", "no_signs" - never "safe".
 * India-aware: digital arrest, KYC/SIM/electricity threats, UPI collect requests, parcel/customs, task and job-fee scams, English + Hindi/Hinglish cues. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SafeLinkScamText = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Official domains for common Indian brands. A link claiming to be one of them but pointing elsewhere is a strong signal.
  const BRANDS = [
    { id: 'SBI', re: /\b(sbi|state bank of india|yono)\b/i, domains: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in', 'sbiyono.sbi'] },
    { id: 'HDFC Bank', re: /\bhdfc\b/i, domains: ['hdfcbank.com'] },
    { id: 'ICICI Bank', re: /\bicici\b/i, domains: ['icicibank.com'] },
    { id: 'Axis Bank', re: /\baxis bank\b/i, domains: ['axisbank.com'] },
    { id: 'Kotak', re: /\bkotak\b/i, domains: ['kotak.com'] },
    { id: 'Punjab National Bank', re: /\b(pnb|punjab national bank)\b/i, domains: ['pnbindia.in', 'netbanking.pnbindia.in'] },
    { id: 'Bank of Baroda', re: /\b(bank of baroda|bob world)\b/i, domains: ['bankofbaroda.in', 'bankofbaroda.com'] },
    { id: 'Paytm', re: /\bpaytm\b/i, domains: ['paytm.com'] },
    { id: 'PhonePe', re: /\bphonepe\b/i, domains: ['phonepe.com'] },
    { id: 'Google Pay', re: /\b(google ?pay|gpay)\b/i, domains: ['pay.google.com', 'google.com'] },
    { id: 'NPCI / UPI', re: /\bnpci\b/i, domains: ['npci.org.in'] },
    { id: 'IRCTC', re: /\birctc\b/i, domains: ['irctc.co.in'] },
    { id: 'Income Tax Dept', re: /\b(income tax|incometax|itr refund)\b/i, domains: ['incometax.gov.in', 'incometaxindia.gov.in'] },
    { id: 'UIDAI / Aadhaar', re: /\b(uidai|aadhaar|aadhar)\b/i, domains: ['uidai.gov.in', 'myaadhaar.uidai.gov.in'] },
    { id: 'EPFO', re: /\b(epfo|provident fund)\b/i, domains: ['epfindia.gov.in', 'epfindia.com'] },
    { id: 'India Post', re: /\bindia ?post\b/i, domains: ['indiapost.gov.in'] },
    { id: 'Amazon', re: /\bamazon\b/i, domains: ['amazon.in', 'amazon.com', 'amzn.in'] },
    { id: 'Flipkart', re: /\bflipkart\b/i, domains: ['flipkart.com'] },
    { id: 'Jio', re: /\b(jio|reliance jio)\b/i, domains: ['jio.com'] },
    { id: 'Airtel', re: /\bairtel\b/i, domains: ['airtel.in'] },
    { id: 'DHL', re: /\bdhl\b/i, domains: ['dhl.com'] },
    { id: 'FedEx', re: /\bfedex\b/i, domains: ['fedex.com'] },
    { id: 'Blue Dart', re: /\bblue ?dart\b/i, domains: ['bluedart.com'] }
  ];

  // Real, official places to report or get help (shown to the user).
  const OFFICIAL = {
    cyberHelpline: '1930',
    cyberPortal: 'https://cybercrime.gov.in',
    sancharSaathi: 'https://sancharsaathi.gov.in',
    emergency: '112'
  };

  const NEG_SHARE = /(do not|don't|dont|never|not to)\s+(share|tell|give|disclose)|kisi (ko )?(na|nahi)|साझा न|किसी को न/i;

  // Each rule: id, title, why, points, test(text, ctx) -> boolean
  const RULES = [
    { id: 'DIGITAL_ARREST', points: 55, title: 'Claims you are being arrested or investigated',
      why: 'Police, CBI, ED, customs or courts never arrest people over a phone or video call or ask them to stay on a call. "Digital arrest" is a known scam.',
      test: (t) => /(digital arrest|arrest warrant|you (are|will be) arrested|being arrested|money laundering case|narcotics|drugs? (found|seized)|cbi|enforcement directorate|\bnia\b|cyber ?cell|supreme court notice|गिरफ्तार|गिरफ़्तार|वारंट|arrest ho(ga|nge|jayega)|giraftar)/i.test(t) },
    { id: 'STAY_ON_CALL', points: 30, title: 'Tells you to stay on the call or keep it secret',
      why: 'Scammers isolate victims so nobody can warn them.',
      test: (t) => /(stay on (the )?(call|line|video)|do not (disconnect|hang up|tell anyone|inform anyone)|don'?t (disconnect|hang up|tell anyone)|keep (this|it) (confidential|secret)|video call (is )?(mandatory|compulsory)|kisi ko (mat|na) bata|call (mat|na) kaat)/i.test(t) },
    { id: 'OTP_PIN_REQUEST', points: 45, title: 'Asks for an OTP, PIN, CVV or password',
      why: 'A real bank, courier or government office never asks you to read out or send an OTP, PIN, CVV or password.',
      test: (t) => !NEG_SHARE.test(t) && /((share|send|tell|give|enter|provide|read out|forward|bata(o|iye|na)?|batayen|bhejo|de)\b[^.\n]{0,40}\b(otp|pin|cvv|password|passcode|mpin|upi pin|ओटीपी|पिन)\b|\b(otp|pin|cvv|ओटीपी)\b[^.\n]{0,25}\b(share|send|tell|bata|bhej|batao)\b)/i.test(t) },
    { id: 'KYC_BLOCK_THREAT', points: 40, title: 'Threatens to block an account, SIM, card or service',
      why: 'Fake "KYC pending / account blocked / SIM will be disconnected / electricity cut tonight" messages push you to click or call.',
      test: (t) => /((kyc|pan|aadhaar|aadhar)[^.\n]{0,40}(update|expire|pending|verify|incomplete|suspend|block)|(account|sim|card|upi|wallet|electricity|power|connection|gas)[^.\n]{0,40}(will be |is |has been )?(block|blocked|suspend|suspended|disconnect|disconnected|deactivat|freez|frozen|cut)|\bband ho (jayega|jaega|jayegi)|बंद हो जाएगा|ब्लॉक)/i.test(t) },
    { id: 'UPI_COLLECT', points: 45, title: 'Asks you to approve a collect request, scan a QR or enter your PIN to "receive" money',
      why: 'You never need to enter a PIN or scan a QR to receive money. Doing so sends money out.',
      test: (t) => /((scan|scanning)[^.\n]{0,30}(qr|code)[^.\n]{0,50}(receive|refund|cashback|claim|get paid|payment)|(receive|refund|cashback|claim)[^.\n]{0,60}(scan|enter)[^.\n]{0,25}(qr|pin)|(approve|accept|click)[^.\n]{0,25}(collect|request)[^.\n]{0,40}(receive|refund|cashback)|collect request)/i.test(t) },
    { id: 'REMOTE_ACCESS', points: 50, title: 'Asks you to install a remote-control or unknown app',
      why: 'Apps like AnyDesk, TeamViewer or QuickSupport give the caller full control of your phone or PC. APK files from links are a common way to steal OTPs.',
      test: (t) => /(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|airdroid|screen ?share app|install (this|the) (app|apk)|download (this|the) apk|\.apk\b)/i.test(t) },
    { id: 'PARCEL_CUSTOMS', points: 35, title: 'Says a parcel is held, or customs/drugs were found in it',
      why: 'A common opening for digital-arrest and payment scams. Check tracking only on the courier\'s official site.',
      test: (t) => /(parcel|package|courier|consignment|shipment)[^.\n]{0,60}(held|seized|stuck|detained|customs|illegal|drugs?|passport|returned|undelivered|address (is )?(incomplete|incorrect))|customs (duty|fee|clearance)[^.\n]{0,30}(pay|payment|pending)/i.test(t) },
    { id: 'PRIZE_LOTTERY', points: 35, title: 'Says you won a prize, lottery or cashback',
      why: 'You cannot win a contest you did not enter. These messages ask for a "processing fee" or your details.',
      test: (t) => /(you (have )?won|lucky (winner|draw)|lottery|kbc|congratulations[^.\n]{0,40}(won|selected|prize|reward)|claim (your )?(prize|reward|gift)|jackpot)/i.test(t) },
    { id: 'INVESTMENT', points: 35, title: 'Promises guaranteed or very high returns',
      why: 'Guaranteed returns, "stock tips" in private groups and double-your-money crypto offers are the pattern of investment fraud.',
      test: (t) => /(guaranteed (returns?|profit|income)|assured (returns?|profit)|double (your )?money|(\d{2,3})\s?% (returns?|profit) (in|per|every)|daily profit|vip (stock )?(tips|group)|insider tip|crypto (doubling|giveaway)|trading group|invest[^.\n]{0,40}(whatsapp|telegram))/i.test(t) },
    { id: 'TASK_SCAM', points: 40, title: 'Offers money for simple online tasks (like, rate, subscribe)',
      why: 'Task scams pay small amounts first, then demand larger "deposits" you never get back.',
      test: (t) => /((like|rate|review|subscribe|follow)[^.\n]{0,40}(earn|get paid|rs\.?\s?\d|₹\s?\d)|(earn|make)[^.\n]{0,25}(rs\.?\s?|₹\s?)\d[\d,]*[^.\n]{0,25}(per|a|every) day|part[- ]time[^.\n]{0,30}(earn|income)|work from home[^.\n]{0,50}(earn|income|salary)|prepaid task|complete (\d+ )?tasks?)/i.test(t) },
    { id: 'UPFRONT_FEE', points: 45, title: 'Asks you to pay a fee first (registration, deposit, processing, kit)',
      why: 'Real employers, banks and government offices do not charge you to get a job, loan or refund.',
      test: (t) => /((pay|deposit|transfer|send)[^.\n]{0,40}(registration|processing|security|refundable|training|kit|laptop|insurance|verification|clearance|release|admin|file) (fee|charge|charges|deposit|amount)|(registration|processing|security|training|verification|clearance|kit|laptop) (fee|charges?|deposit)[^.\n]{0,40}(rs\.?|₹|inr|\d)|refundable (deposit|fee|amount)|advance (fee|payment) (for|to))/i.test(t) },
    { id: 'URGENCY', points: 15, title: 'Pressures you to act immediately',
      why: 'Scammers rush you so you do not stop to check.',
      test: (t) => /(within (the next )?\d+ ?(minutes?|mins?|hours?|hrs?)|immediately|right now|urgent(ly)?|last (chance|warning|date)|today only|expires? (today|tonight)|act now|turant|abhi (ke abhi )?(karo|click|call)|तुरंत|अभी)/i.test(t) },
    { id: 'MOVE_TO_CHAT', points: 20, title: 'Moves you to WhatsApp or Telegram',
      why: 'Moving to private chat apps takes the conversation away from places where it can be moderated or traced.',
      test: (t) => /(contact|message|chat|join|reach|apply)[^.\n]{0,30}(on |via |through |at )?(whatsapp|telegram|signal)|wa\.me\/|t\.me\/|whatsapp (me|us) (on|at)/i.test(t) },
    { id: 'AUTHORITY_CLAIM', points: 15, title: 'Claims to be from a bank, police, government or courier',
      why: 'Scammers borrow trusted names. Do not trust caller ID or the sender name.',
      test: (t) => /(rbi|reserve bank|trai|telecom (department|authority)|dot\b|customs (officer|department)|police (officer|station|department)|inspector|bank (manager|officer|representative)|customer care executive|income tax (officer|department)|cyber ?crime (officer|police))/i.test(t) }
  ];

  const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"')\]]+|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|co\.in|org|net|xyz|top|icu|vip|click|link|site|online|shop|app|live|club|info|cc|ru|cn|tk|ml|ga|cf|gq|buzz|today)\b[^\s<>"')\]]*)/gi;
  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'rb.gy', 'is.gd', 'shorturl.at', 'tiny.cc', 'ow.ly', 'rebrand.ly', 'goo.gl', 'lnkd.in'];

  function hostOf(u) {
    try { return new URL(/^https?:\/\//i.test(u) ? u : 'http://' + u).hostname.toLowerCase().replace(/^www\./, ''); } catch (_) { return ''; }
  }
  function inDomain(host, d) { return host === d || host.endsWith('.' + d); }
  function extractLinks(text) { return Array.from(new Set((String(text).match(URL_RE) || []).map((u) => u.replace(/[.,;:!?]+$/, '')))).slice(0, 20); }

  function linkReasons(text) {
    const out = [];
    const links = extractLinks(text);
    for (const l of links) {
      const h = hostOf(l); if (!h) continue;
      if (SHORTENERS.some((s) => inDomain(h, s))) out.push({ code: 'SHORT_LINK', title: 'Contains a shortened link (' + h + ')', detail: 'A short link hides where it really goes. Do not open it from an unexpected message.', points: 20 });
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) out.push({ code: 'IP_LINK', title: 'Link points to a raw IP address', detail: h, points: 30 });
      if (/\.(xyz|top|icu|vip|click|link|buzz|tk|ml|ga|cf|gq)$/.test(h)) out.push({ code: 'ODD_TLD', title: 'Link uses a domain ending often seen in scams (' + h + ')', detail: 'These cheap endings are common in fraud, though not every site using them is bad.', points: 15 });
      if (/^http:\/\//i.test(l)) out.push({ code: 'PLAIN_HTTP', title: 'Link is not encrypted (http)', detail: l.slice(0, 80), points: 10 });
      if (/\.apk(\?|$)/i.test(l)) out.push({ code: 'APK_LINK', title: 'Link downloads an Android app file (.apk)', detail: 'Installing apps from links can give a scammer your SMS and OTPs.', points: 40 });
    }
    // brand named in the text, but every link goes somewhere else
    if (links.length) {
      for (const b of BRANDS) {
        if (!b.re.test(text)) continue;
        const hosts = links.map(hostOf).filter(Boolean);
        if (hosts.length && !hosts.some((h) => b.domains.some((d) => inDomain(h, d)))) {
          out.push({ code: 'BRAND_LINK_MISMATCH', title: 'Mentions ' + b.id + ' but the link is not an official ' + b.id + ' address', detail: 'Link goes to ' + hosts[0] + '. Official: ' + b.domains.slice(0, 2).join(', ') + '.', points: 40 });
          break;
        }
      }
    }
    return out;
  }

  function verdictFor(score) { return score >= 50 ? 'risky' : score >= 20 ? 'cant_tell' : 'no_signs'; }
  const DISCLAIMER = 'This result comes from programmed rules, so it is a guess and can be wrong in both directions. Use it as a prompt to check, not as proof.';
  const VERDICT_TEXT = {
    risky: { label: 'Risky: stop and verify', action: 'Do not pay, click, install or share any code. Hang up. Call the organisation on the number printed on your card or on its official website. If money was already sent, call 1930 at once.' },
    cant_tell: { label: "Can't tell: pause and check", action: 'Some warning signs are present. Do not act yet. Ask a family member, or check with the organisation using a number you look up yourself. If unsure, call 1930.' },
    no_signs: { label: 'No scam signs found', action: 'No known warning signs matched. This is not a guarantee. Still never share OTPs or PINs, and verify anything involving money.' }
  };

  function finish(reasons, extra) {
    const seen = new Set(); const uniq = [];
    for (const r of reasons) if (!seen.has(r.code)) { seen.add(r.code); uniq.push(r); }
    uniq.sort((a, b) => b.points - a.points);
    let score = Math.min(100, uniq.reduce((s, r) => s + r.points, 0));
    // several different strong signals together are decisive
    if (uniq.filter((r) => r.points >= 35).length >= 2) score = Math.max(score, 60);
    const verdict = verdictFor(score);
    return Object.assign({ disclaimer: DISCLAIMER, verdict, label: VERDICT_TEXT[verdict].label, action: VERDICT_TEXT[verdict].action, score, reasons: uniq, help: OFFICIAL }, extra || {});
  }

  function analyzeMessage(text) {
    const t = String(text || '').slice(0, 20000);
    if (t.trim().length < 8) return finish([], { empty: true });
    const reasons = [];
    for (const r of RULES) { try { if (r.test(t)) reasons.push({ code: r.id, title: r.title, detail: r.why, points: r.points }); } catch (_) { /* ignore */ } }
    reasons.push(...linkReasons(t));
    return finish(reasons);
  }

  // ---------- job / internship offers (InternShield) ----------
  const JOB_RULES = [
    { id: 'JOB_FEE', points: 60, title: 'Asks you to pay money to get the job, internship or certificate',
      why: 'Genuine employers pay you. Registration, training, kit, laptop, "security deposit" or certificate fees are the classic fake-offer pattern.',
      test: (t) => /((registration|joining|training|onboarding|processing|security|kit|laptop|id card|certificate|verification|interview|placement) (fee|fees|charges?|deposit|amount)|pay[^.\n]{0,40}(to (get|confirm|secure)|for) (the )?(job|offer|internship|certificate|seat|slot)|refundable (security )?deposit)/i.test(t) },
    { id: 'JOB_NO_INTERVIEW', points: 30, title: 'Offer without a proper interview or application',
      why: 'Being "selected" for a job you never applied for, with no interview, is a red flag.',
      test: (t) => /(selected (without|directly)|no interview|without (any )?interview|direct (joining|selection|offer)|you (have been|are) (shortlisted|selected)[^.\n]{0,60}(whatsapp|telegram|pay|fee)|offer letter (will be )?(sent|issued) (after|on) (payment|fee))/i.test(t) },
    { id: 'JOB_STIPEND_TOO_GOOD', points: 30, title: 'Pay looks too good for the work described',
      why: 'High pay for "no experience", "typing" or "like/rate" work is a bait.',
      test: (t) => /((no experience|freshers? (can|welcome)|any qualification|10th pass|12th pass|typing|data entry|copy paste|form filling|rating|like and share|mobile work)[^.\n]{0,80}(₹|rs\.?|inr)\s?\d{2,3}[,]?\d{3}|(₹|rs\.?|inr)\s?\d{2,3}[,]?\d{3}[^.\n]{0,40}(per (month|week)|monthly|weekly)[^.\n]{0,80}(no experience|freshers?|work from home|part[- ]time))/i.test(t) },
    { id: 'JOB_FREE_EMAIL', points: 20, title: 'Company mail comes from a free email address',
      why: 'Real companies use their own domain. A Gmail/Yahoo/Outlook address for an "HR" is suspicious.',
      test: (t) => /\b(hr|career|careers|recruit|recruiter|hiring|jobs?|talent|placement)[a-z0-9._-]*@(gmail|yahoo|outlook|hotmail|rediffmail|proton(mail)?)\.(com|in|me)\b/i.test(t) },
    { id: 'JOB_CHAT_ONLY', points: 25, title: 'Hiring done only over WhatsApp or Telegram',
      why: 'Serious recruiters use official emails and portals, not only chat apps.',
      test: (t) => /(whatsapp|telegram)[^.\n]{0,60}(interview|hr|recruit|apply|resume|cv|offer)|(interview|hr|recruit|apply|resume|cv|offer)[^.\n]{0,60}(whatsapp|telegram)/i.test(t) },
    { id: 'JOB_DOCS_UPFRONT', points: 30, title: 'Asks for Aadhaar, PAN, bank or card details before any contract',
      why: 'Do not hand over identity or bank details before you have verified the company and signed a proper offer.',
      test: (t) => /(send|share|submit|upload|provide)[^.\n]{0,40}(aadhaar|aadhar|pan (card|number)|bank (details|account|statement)|passbook|cheque|debit card|credit card)[^.\n]{0,60}(job|offer|joining|salary|payroll|internship|registration|verification)|(salary|payroll|stipend)[^.\n]{0,50}(bank (details|account)|account number)/i.test(t) },
    { id: 'JOB_URGENT_JOIN', points: 15, title: 'Pushes you to confirm or join in a hurry',
      why: 'Pressure to accept within hours leaves no time to verify.',
      test: (t) => /(confirm|reply|pay|join|accept)[^.\n]{0,40}(within (the next )?\d+ ?(hours?|hrs?|minutes?)|today|immediately|by (tonight|tomorrow))|limited (seats|slots|vacancies)/i.test(t) }
  ];
  const JOB_ACTION = {
    risky: 'Do not pay and do not send documents. Look the company up on its own website and on MCA (mca.gov.in), and apply only through official portals such as the AICTE internship portal or your college placement cell.',
    cant_tell: 'Verify first: find the company on its official website, find the HR contact there (not in the message), and ask your placement cell.',
    no_signs: 'No known fake-offer signs matched. Still confirm the company independently before sharing documents, and never pay to get a job.'
  };
  function analyzeJobOffer(text) {
    const t = String(text || '').slice(0, 20000);
    if (t.trim().length < 8) return finish([], { empty: true });
    const reasons = [];
    for (const r of JOB_RULES) { try { if (r.test(t)) reasons.push({ code: r.id, title: r.title, detail: r.why, points: r.points }); } catch (_) { /* ignore */ } }
    for (const r of RULES) if (['MOVE_TO_CHAT', 'URGENCY', 'UPFRONT_FEE', 'OTP_PIN_REQUEST'].includes(r.id) && r.test(t)) reasons.push({ code: r.id, title: r.title, detail: r.why, points: r.points });
    reasons.push(...linkReasons(t));
    const res = finish(reasons);
    res.action = JOB_ACTION[res.verdict];
    return res;
  }

  // ---------- Panic Quick-Check: five yes/no questions ----------
  const QUICK_QUESTIONS = [
    { id: 'claims', en: 'Is someone saying they are police, CBI, a bank, customs or a courier?', hi: 'क्या कोई खुद को पुलिस, CBI, बैंक, कस्टम या कूरियर वाला बता रहा है?', mr: 'कोणी स्वतःला पोलीस, CBI, बँक, कस्टम किंवा कुरिअरवाला म्हणत आहे का?' },
    { id: 'isolate', en: 'Are they telling you to stay on the call or video, or keep it secret?', hi: 'क्या वे कह रहे हैं कि कॉल या वीडियो पर बने रहें या किसी को न बताएँ?', mr: 'ते कॉल किंवा व्हिडिओवर राहायला किंवा कोणाला न सांगायला सांगत आहेत का?' },
    { id: 'asks', en: 'Are they asking for money, an OTP/PIN, a QR scan or to install an app?', hi: 'क्या वे पैसे, OTP/PIN, QR स्कैन या कोई ऐप इंस्टॉल करने को कह रहे हैं?', mr: 'ते पैसे, OTP/PIN, QR स्कॅन किंवा अॅप इंस्टॉल करायला सांगत आहेत का?' },
    { id: 'rush', en: 'Are they threatening you or giving a short deadline?', hi: 'क्या वे धमकी दे रहे हैं या जल्दी करने का दबाव डाल रहे हैं?', mr: 'ते धमकी देत आहेत का किंवा घाई करायला लावत आहेत का?' },
    { id: 'unasked', en: 'Did they contact you first, without you asking?', hi: 'क्या उन्होंने खुद पहले संपर्क किया, आपने नहीं माँगा था?', mr: 'त्यांनी स्वतःहून आधी संपर्क केला का, तुम्ही मागितले नव्हते?' }
  ];
  function quickCheck(answers) {
    const a = {}; let yes = 0;
    for (const q of QUICK_QUESTIONS) { a[q.id] = !!(answers && answers[q.id]); if (a[q.id]) yes++; }
    const reasons = QUICK_QUESTIONS.filter((q) => a[q.id]).map((q) => ({ code: 'Q_' + q.id.toUpperCase(), title: q.en, detail: '', points: 20 }));
    let verdict = yes >= 3 || (a.asks && yes >= 2) || (a.claims && a.isolate) ? 'risky' : yes >= 1 ? 'cant_tell' : 'no_signs';
    return { disclaimer: DISCLAIMER, verdict, label: VERDICT_TEXT[verdict].label, action: VERDICT_TEXT[verdict].action, yes, reasons, help: OFFICIAL };
  }

  // ---------- After-fraud first-hour checklist (Golden Hour) ----------
  const AFTER_STEPS = [
    { id: 'call1930', en: 'Call 1930 right now (National Cyber Crime Helpline). Reporting in the first hour gives the best chance of freezing the money.', hi: 'अभी 1930 (राष्ट्रीय साइबर अपराध हेल्पलाइन) पर कॉल करें। पहले घंटे में रिपोर्ट करने से पैसे रुकने की संभावना सबसे अच्छी होती है।', mr: 'आत्ताच 1930 (राष्ट्रीय सायबर गुन्हे हेल्पलाइन) वर कॉल करा. पहिल्या तासात तक्रार केल्यास पैसे थांबवण्याची शक्यता सर्वाधिक असते.' },
    { id: 'bank', en: 'Call your bank or UPI app support. Ask them to block the card/UPI and to flag the transaction as fraud.', hi: 'अपने बैंक या UPI ऐप की सहायता को कॉल करें। कार्ड/UPI ब्लॉक कराएँ और लेनदेन को धोखाधड़ी के रूप में दर्ज कराएँ।', mr: 'तुमच्या बँकेला किंवा UPI अॅप सपोर्टला कॉल करा. कार्ड/UPI ब्लॉक करा आणि व्यवहार फसवणूक म्हणून नोंदवा.' },
    { id: 'portal', en: 'File a complaint at cybercrime.gov.in with the transaction details.', hi: 'लेनदेन के विवरण के साथ cybercrime.gov.in पर शिकायत दर्ज करें।', mr: 'व्यवहाराच्या तपशिलासह cybercrime.gov.in वर तक्रार नोंदवा.' },
    { id: 'evidence', en: 'Keep everything: do not delete chats, call logs or SMS. Take screenshots of numbers, UPI IDs, links and payment receipts.', hi: 'सब कुछ सुरक्षित रखें: चैट, कॉल लॉग या SMS न हटाएँ। नंबर, UPI ID, लिंक और भुगतान रसीद के स्क्रीनशॉट लें।', mr: 'सर्व काही जपून ठेवा: चॅट, कॉल लॉग किंवा SMS हटवू नका. नंबर, UPI ID, लिंक आणि पेमेंट पावतीचे स्क्रीनशॉट घ्या.' },
    { id: 'passwords', en: 'If you shared a password or OTP: change passwords from a safe device, sign out of all devices and turn on two-step verification.', hi: 'अगर पासवर्ड या OTP बताया है: सुरक्षित डिवाइस से पासवर्ड बदलें, सभी डिवाइस से साइन आउट करें और टू-स्टेप वेरिफिकेशन चालू करें।', mr: 'पासवर्ड किंवा OTP दिला असेल तर: सुरक्षित डिव्हाइसवरून पासवर्ड बदला, सर्व डिव्हाइसवरून साइन आउट करा आणि टू-स्टेप व्हेरिफिकेशन चालू करा.' },
    { id: 'app', en: 'If you installed an app on a caller\'s request: switch to airplane mode, uninstall it, and have the phone checked or reset.', hi: 'अगर कॉल करने वाले के कहने पर ऐप इंस्टॉल किया: एयरप्लेन मोड चालू करें, ऐप हटाएँ और फोन की जाँच या रीसेट कराएँ।', mr: 'कॉल करणाऱ्याच्या सांगण्यावरून अॅप इंस्टॉल केले असल्यास: विमान मोड चालू करा, अॅप काढा आणि फोन तपासा किंवा रीसेट करा.' },
    { id: 'sanchar', en: 'Report the scam number or message on sancharsaathi.gov.in (Chakshu) so it can be blocked.', hi: 'स्कैम नंबर या संदेश की रिपोर्ट sancharsaathi.gov.in (चक्षु) पर करें ताकि उसे ब्लॉक किया जा सके।', mr: 'स्कॅम नंबर किंवा मेसेज sancharsaathi.gov.in (चक्षु) वर कळवा, म्हणजे तो ब्लॉक करता येईल.' },
    { id: 'family', en: 'Tell a trusted family member. Scammers rely on shame and silence.', hi: 'किसी भरोसेमंद परिवार के सदस्य को बताएँ। ठग शर्म और चुप्पी पर निर्भर रहते हैं।', mr: 'विश्वासू कुटुंबातील व्यक्तीला सांगा. फसवणूक करणारे लाज आणि गप्प राहण्यावर अवलंबून असतात.' },
    { id: 'fir', en: 'For a large loss, also file an FIR at your local police station and keep the acknowledgement number.', hi: 'बड़े नुकसान पर अपने स्थानीय थाने में FIR भी दर्ज कराएँ और पावती संख्या सँभालकर रखें।', mr: 'मोठे नुकसान झाले असल्यास स्थानिक पोलीस ठाण्यात FIR नोंदवा आणि पावती क्रमांक जपून ठेवा.' }
  ];

  function evidencePack(f) {
    const v = (k) => String((f && f[k]) || '').trim().slice(0, 500) || '(not provided)';
    return [
      'CYBER FRAUD REPORT - DRAFT (check every detail before submitting)',
      '',
      'Date and time of incident: ' + v('when'),
      'How the fraudster contacted me (call / SMS / WhatsApp / website / app): ' + v('channel'),
      'Fraudster phone number(s) / UPI ID(s) / website(s): ' + v('who'),
      'Amount lost (INR): ' + v('amount'),
      'My bank / UPI app and last 4 digits of account: ' + v('bank'),
      'Transaction ID(s) / UTR number(s): ' + v('txn'),
      'What happened, in order: ' + v('story'),
      '',
      'Already done: ' + v('done'),
      '',
      'Attachments to keep ready: screenshots of chats, call log, payment receipt, bank SMS.',
      'Report at: cybercrime.gov.in  |  Helpline: 1930'
    ].join('\n');
  }
  function familyMessage(res, lang) {
    const head = { en: 'SafeLink check result: ', hi: 'SafeLink जाँच परिणाम: ', mr: 'SafeLink तपासणी निकाल: ' }[lang || 'en'] || 'SafeLink check result: ';
    const tail = { en: ' Please do not pay or share any code until we talk. Helpline: 1930.', hi: ' कृपया बात करने से पहले कोई भुगतान या कोड साझा न करें। हेल्पलाइन: 1930।', mr: ' कृपया बोलण्यापूर्वी कोणतेही पेमेंट किंवा कोड शेअर करू नका. हेल्पलाइन: 1930.' }[lang || 'en'];
    return head + res.label + '.' + tail;
  }

  return { DISCLAIMER, analyzeMessage, analyzeJobOffer, quickCheck, QUICK_QUESTIONS, AFTER_STEPS, evidencePack, familyMessage, extractLinks, BRANDS, OFFICIAL, RULES, JOB_RULES, VERDICT_TEXT };
});
