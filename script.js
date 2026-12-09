/* CyberTrust — plain JavaScript. All checks and progress stay on this device. */

var MESSAGE_EXAMPLES = [
  "Congratulations! You are selected for a work from home internship. Pay a Rs 999 registration fee immediately and share your Aadhaar and OTP at http://intern-offer-hr.example/claim",
  "Dear students, the Computer Science seminar will be held in Room 204 on Friday at 2 PM. Check the official college notice board for details. No registration fee is required."
];

var URL_EXAMPLES = [
  "http://sbi-kyc-update.example/login",
  "https://www.google.com"
];

var SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"];
var RISKY_TLDS = [".xyz", ".top", ".click", ".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz"];
var OFFICIAL_DOMAINS = {
  paypal: ["paypal.com"], amazon: ["amazon.com", "amazon.in"], google: ["google.com"],
  apple: ["apple.com"], microsoft: ["microsoft.com"], netflix: ["netflix.com"],
  sbi: ["onlinesbi.sbi", "sbi.co.in"], hdfc: ["hdfcbank.com"], icici: ["icicibank.com"],
  paytm: ["paytm.com"], phonepe: ["phonepe.com"], flipkart: ["flipkart.com"],
  whatsapp: ["whatsapp.com"], instagram: ["instagram.com"], facebook: ["facebook.com"]
};

function includesAny(text, phrases) {
  var matches = [];
  for (var i = 0; i < phrases.length; i++) {
    if (text.indexOf(phrases[i]) !== -1) matches.push(phrases[i]);
  }
  return matches;
}

function includesAnyNotNegated(text, phrases) {
  var matches = [];
  for (var i = 0; i < phrases.length; i++) {
    var index = text.indexOf(phrases[i]);
    if (index === -1) continue;
    var before = text.slice(Math.max(0, index - 60), index);
    if (/(?:^|\b)(?:no|never|not|without)\b[^.!?\n]{0,60}$/i.test(before)) continue;
    matches.push(phrases[i]);
  }
  return matches;
}

function riskFromScore(score) {
  return score >= 50 ? "High" : score >= 20 ? "Medium" : "Low";
}

function checkUrl(input) {
  var raw = String(input || "").trim();
  var findings = [];
  if (!raw) {
    return { score: 0, level: "Low", host: "", findings: [{ label: "No address entered", detail: "Enter a website address to inspect its patterns.", weight: 0 }] };
  }

  var normalized = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : "https://" + raw;
  var url;
  try {
    url = new URL(normalized);
    if (!url.hostname) throw new Error("Missing hostname");
  } catch (error) {
    return {
      score: 30, level: "Medium", host: raw,
      findings: [{ label: "Address could not be parsed", detail: "Check for missing characters or an invalid format. Do not open it until you can verify the destination.", weight: 30 }]
    };
  }

  var host = url.hostname.toLowerCase();
  function add(label, detail, weight) { findings.push({ label: label, detail: detail, weight: weight }); }

  if (url.protocol === "http:") add("Uses insecure HTTP", "Information sent to this site is not protected by HTTPS encryption.", 20);
  if (url.protocol !== "http:" && url.protocol !== "https:") add("Unusual web protocol", "This address does not use a standard HTTP or HTTPS connection.", 25);
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) add("No connection type was written", "The checker assumed HTTPS so it could inspect the address. Confirm the real destination yourself.", 5);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add("Raw IP address instead of a domain", "Scam sites sometimes use numbers to avoid a recognizable domain name.", 30);
  if (host.indexOf("xn--") !== -1) add("Punycode look-alike domain", "Special characters can make one website name look like another.", 25);
  if (raw.indexOf("@") !== -1 || url.username) add("Contains an @ sign", "The text before @ can look like a trusted brand while the real destination comes after it.", 25);
  if (SHORTENERS.indexOf(host) !== -1) add("Shortened link hides the destination", "Use a reputable link expander or ask the sender for the full address before visiting.", 15);

  for (var t = 0; t < RISKY_TLDS.length; t++) {
    if (host.slice(-RISKY_TLDS[t].length) === RISKY_TLDS[t]) {
      add("Domain ending deserves extra caution", "This ending is inexpensive and frequently abused, although not every site using it is malicious.", 15);
      break;
    }
  }

  var brands = Object.keys(OFFICIAL_DOMAINS);
  for (var b = 0; b < brands.length; b++) {
    var brand = brands[b];
    if (host.indexOf(brand) !== -1) {
      var official = OFFICIAL_DOMAINS[brand];
      var isOfficial = false;
      for (var d = 0; d < official.length; d++) {
        if (host === official[d] || host.slice(-(official[d].length + 1)) === "." + official[d]) isOfficial = true;
      }
      if (!isOfficial) add("Possible " + brand + " impersonation", "The address contains a brand name, but it is not on that brand's known official domain in this demo dataset.", 40);
      break;
    }
  }

  if (host.split(".").length > 4) add("Unusually many subdomains", "Extra words before the real domain can distract from the actual destination.", 10);
  if ((host.match(/-/g) || []).length >= 2) add("Multiple hyphens in the domain", "This pattern is common in manually created look-alike domains.", 10);
  if (raw.length > 75) add("Unusually long address", "Long addresses can hide misleading text and tracking parameters.", 10);
  if (/[^\x00-\x7F]/.test(raw)) add("Unusual non-English characters", "Look-alike characters can be used to imitate a familiar website name.", 15);

  var score = Math.min(100, findings.reduce(function (sum, finding) { return sum + finding.weight; }, 0));
  if (!findings.length) add("No common URL warning patterns found", "The address passed these limited demo checks, but its content and ownership have not been verified.", 0);
  return { score: score, level: riskFromScore(score), host: host, findings: findings };
}

function analyzeMessage(input) {
  var text = String(input || "").trim();
  var lower = text.toLowerCase();
  var findings = [];
  function add(label, detail, weight) { findings.push({ label: label, detail: detail, weight: weight }); }

  var urgency = includesAny(lower, ["urgent", "immediately", "within 24 hours", "within 30 minutes", "last warning", "act now", "expires today", "final notice", "right now"]);
  if (urgency.length) add("Creates pressure to act quickly", "Urgency is used to stop you from pausing and verifying: " + urgency.join(", ") + ".", 15);

  var credentials = includesAnyNotNegated(lower, ["otp", "one time password", "password", "cvv", "card number", "upi pin", "atm pin", "aadhaar", "pan card", "bank details", "login credentials"]);
  if (credentials.length) add("Requests sensitive information", "Legitimate organizations should not ask for secrets such as " + credentials.join(", ") + " in an unexpected message.", 30);

  var payments = includesAnyNotNegated(lower, ["registration fee", "processing fee", "customs fee", "release fee", "refundable deposit", "pay rs", "pay ₹", "transfer money", "send money"]);
  if (payments.length) add("Connects the request to a payment", "Unexpected upfront fees and transfers are a common scam pattern: " + payments.join(", ") + ".", 20);

  var bait = includesAny(lower, ["you have won", "lottery", "guaranteed income", "cashback reward", "free gift", "selected for", "work from home", "easy money", "claim your prize"]);
  if (bait.length) add("Uses a tempting or unexpected offer", "Unexpected prizes, jobs and rewards are used to attract attention: " + bait.join(", ") + ".", 15);

  var impersonation = includesAny(lower, ["principal's office", "bank security team", "income tax department", "police cyber cell", "college admin", "courier support"]);
  if (impersonation.length) add("Claims authority or an official identity", "A sender name alone does not prove identity. Verify through an independently found contact channel.", 15);

  var threats = includesAny(lower, ["account suspended", "account blocked", "will be blocked", "legal action", "arrest", "deactivate your account", "lose your scholarship"]);
  if (threats.length) add("Uses threats or fear", "Threats of suspension, arrest or lost benefits are pressure tactics that require independent verification.", 20);

  var secrecy = includesAny(lower, ["do not tell anyone", "keep this confidential", "don't tell your bank", "only on whatsapp"]);
  if (secrecy.length) add("Discourages independent verification", "Asking you to keep the request secret or move to a private channel is a warning sign.", 15);

  var urls = text.match(/(https?:\/\/[^\s]+|www\.[^\s]+|\b[a-z0-9-]+(\.[a-z0-9-]+)+\/?[^\s]*)/gi) || [];
  for (var i = 0; i < Math.min(urls.length, 3); i++) {
    var linkResult = checkUrl(urls[i]);
    for (var f = 0; f < linkResult.findings.length; f++) {
      var linkFinding = linkResult.findings[f];
      if (linkFinding.weight > 0) add("Linked website: " + linkFinding.label, linkFinding.detail + " (" + linkResult.host + ")", Math.min(linkFinding.weight, 30));
    }
  }

  var score = Math.min(100, findings.reduce(function (sum, finding) { return sum + finding.weight; }, 0));
  var level = riskFromScore(score);
  if (!findings.length) add("No common scam phrases detected", "This limited demo found no matching patterns. It cannot confirm the sender, intent or safety of the message.", 0);

  var recommendations;
  if (level === "High") {
    recommendations = ["Do not click links, reply, pay or share any codes.", "Contact the claimed organization using its official app, website or a number you already trust.", "Report the sender through your messaging app and warn others if it targets your college community."];
  } else if (level === "Medium") {
    recommendations = ["Pause before responding and verify the sender through a separate official channel.", "Do not share personal or financial information until the request is independently confirmed.", "Ask a trusted person or your college IT support to review anything you are unsure about."];
  } else {
    recommendations = ["Even with no strong warning signs, verify any unexpected request before acting.", "Keep passwords, OTPs and banking details private at all times.", "If the sender or context feels unusual, confirm through the official app or website instead of replying."];
  }
  return { score: score, level: level, findings: findings, recommendations: recommendations };
}

var TRUST_QUESTIONS = [
  { id: "passwords", text: "How do you handle passwords for your important accounts?", options: [{ label: "I reuse the same one", value: 0 }, { label: "I use a few variations", value: 50 }, { label: "Unique passwords + manager", value: 100 }], suggestion: "Start with your email and banking accounts: give each a unique password and consider a reputable password manager." },
  { id: "twofactor", text: "Where do you use two-factor authentication (2FA)?", options: [{ label: "Not using it", value: 0 }, { label: "On some accounts", value: 50 }, { label: "On all important accounts", value: 100 }], suggestion: "Turn on 2FA for your primary email, banking and social media accounts. An authenticator app is preferable where available." },
  { id: "updates", text: "How quickly do you install phone and computer updates?", options: [{ label: "I usually ignore them", value: 0 }, { label: "When I remember", value: 50 }, { label: "Automatically or promptly", value: 100 }], suggestion: "Enable automatic security updates for your operating system, browser and apps." },
  { id: "privacy", text: "Who can see your personal social media posts and details?", options: [{ label: "Everyone / public", value: 0 }, { label: "A mix of audiences", value: 50 }, { label: "I review and limit access", value: 100 }], suggestion: "Review your social profiles and remove public access to details such as your phone number, location and date of birth." },
  { id: "links", text: "What do you do with an unexpected link or attachment?", options: [{ label: "Open it if it looks real", value: 0 }, { label: "Sometimes check first", value: 50 }, { label: "Verify sender and destination", value: 100 }], suggestion: "Pause on unexpected links. Verify with the sender separately and inspect the actual domain before opening." },
  { id: "wifi", text: "How do you use public Wi-Fi for sensitive activity?", options: [{ label: "Banking on any network", value: 0 }, { label: "Occasionally use it", value: 50 }, { label: "Avoid it; use mobile data", value: 100 }], suggestion: "Avoid banking and sensitive logins on public Wi-Fi. Use your mobile connection or a trusted network instead." }
];

function calculateTrustScore(answers) {
  if (!answers || answers.length !== TRUST_QUESTIONS.length) return 0;
  var total = 0;
  for (var i = 0; i < TRUST_QUESTIONS.length; i++) {
    var value = Number(answers[i]);
    total += value === 100 ? 100 : value === 50 ? 50 : 0;
  }
  return Math.round(total / TRUST_QUESTIONS.length);
}

var SCENARIOS = [
  {
    category: "Fake delivery", sender: "+91 98••• ••214", channel: "SMS · Just now", channelCode: "SMS", isSuspicious: true,
    message: "DELIVERY ALERT: Your package could not be delivered. Pay a ₹2 customs fee within 30 minutes or the parcel will be returned. Update your address here: http://fast-post-track.example/retry",
    highlights: ["₹2 customs fee", "within 30 minutes", "http://fast-post-track.example/retry"],
    signals: ["A tiny fee is used to make the request feel harmless.", "The 30-minute deadline pressures you not to verify.", "The web address is not a recognizable official courier domain.", "An unexpected HTTP link should not receive your payment details."],
    explanation: "This is a suspicious delivery message. Scammers often use a small fee to steal card details rather than to collect the fee itself.",
    tip: "Open the courier's official app or type its known website yourself. Track the parcel using the number from your original order."
  },
  {
    category: "Digital payment scam", sender: "Cashback Help Desk", channel: "Chat message · 2 min ago", channelCode: "CHAT", isSuspicious: true,
    message: "Your ₹2,000 cashback reward is waiting. To receive money, open your UPI app and enter your UPI PIN on the collect request we just sent. Act now before the reward expires today!",
    highlights: ["enter your UPI PIN", "Act now", "expires today"],
    signals: ["You do not need a UPI PIN to receive money.", "A collect request takes money out of your account.", "Urgency and a reward appear together to distract you.", "An unknown help desk cannot be verified from its display name."],
    explanation: "This is a suspicious payment request. Entering your PIN approves a payment; it is never required to receive a genuine transfer.",
    tip: "Decline unexpected collect requests. Check cashback details inside the official payment app without following chat instructions."
  },
  {
    category: "Fake job offer", sender: "Campus Careers HR", channel: "Email · 10 min ago", channelCode: "MAIL", isSuspicious: true,
    message: "Congratulations! You have been selected for a paid work from home internship with guaranteed income of ₹25,000/month. No interview needed. Pay a refundable registration fee of ₹499 immediately to reserve your place. Contact us only on WhatsApp.",
    highlights: ["No interview needed", "registration fee of ₹499 immediately", "only on WhatsApp"],
    signals: ["A guaranteed role with no interview is unrealistic.", "A genuine employer should not charge you to join.", "Immediate payment creates artificial pressure.", "Restricting contact to WhatsApp avoids official verification."],
    explanation: "This is a suspicious internship offer. It combines an attractive promise, an upfront fee and pressure to move to a private channel.",
    tip: "Verify the opening on the employer's official careers page and ask your college placement cell whether they recognize the recruiter."
  },
  {
    category: "Legitimate college notice", sender: "Department of Computer Science", channel: "College portal · 1 hour ago", channelCode: "EDU", isSuspicious: false,
    message: "Dear students, the cybersecurity awareness seminar will be held in Room 204 on Friday at 2 PM. Bring your college ID for attendance. No registration fee is required. Details are also available on the notice board outside the department office.",
    highlights: [],
    signals: ["It gives a specific room, date and time that you can verify.", "It does not request passwords, OTPs or banking details.", "There is no payment demand or artificial urgency.", "A physical notice board provides an independent way to confirm it."],
    explanation: "This message looks legitimate because it contains routine event information and offers an independent way to verify it. You should still confirm unfamiliar senders.",
    tip: "For college notices, compare with the official portal or notice board rather than trusting a forwarded screenshot."
  },
  {
    category: "Authority impersonation", sender: "Principal's Office (Forwarded)", channel: "Chat message · Just now", channelCode: "CHAT", isSuspicious: true,
    message: "This is the Principal's Office. Your student account has been blocked. Send the OTP you just received to restore access immediately. Do not tell anyone about this process because your records are confidential.",
    highlights: ["Send the OTP", "immediately", "Do not tell anyone"],
    signals: ["No legitimate administrator needs your OTP.", "A display name does not prove the sender's identity.", "Blocking your account is used as a fear tactic.", "Secrecy is specifically designed to stop you asking for help."],
    explanation: "This is a suspicious impersonation attempt. The sender combines claimed authority, fear, an OTP request and secrecy.",
    tip: "Stop responding and contact the college office using the official number or in person. Never forward an OTP to anyone."
  },
  {
    category: "Legitimate safety reminder", sender: "Your Bank · Official app", channel: "In-app notification · Today", channelCode: "APP", isSuspicious: false,
    message: "Your monthly account statement is ready. To view it, open the official banking app you already use or type the bank's website address yourself. We will never ask for your OTP, password or UPI PIN. No action is needed if you do not need the statement.",
    highlights: [],
    signals: ["It directs you to an app you already use, not a new link.", "It explicitly tells you never to share sensitive credentials.", "There is no payment request or urgent deadline.", "You can safely ignore the notification without losing access."],
    explanation: "This looks legitimate because it avoids links, credentials, urgency and threats. It also encourages an independent route to the service.",
    tip: "Use bookmarks or apps you installed yourself for banking. Do not search for customer-care numbers in unsolicited messages."
  }
];

var LESSONS = [
  {
    id: "phishing", title: "Phishing & Message Scams", subtitle: "Read beyond the display name", duration: "4 minute lesson", badge: "Phish Spotter",
    summary: "Phishing messages imitate people or organizations you trust. Their goal is to make you click, reply, pay or reveal information before you have time to think.",
    points: [
      { title: "Check the real sender", text: "A name, logo or profile photo proves nothing. Inspect the full email address and verify through another channel." },
      { title: "Notice emotional pressure", text: "Fear, urgency, prizes and authority are designed to override careful thinking." },
      { title: "Verify the destination", text: "The visible link text can differ from the real address. Use official apps or bookmarks when possible." }
    ],
    quiz: { question: "A college message asks for your OTP to prevent your account being blocked. What is the safest response?", options: ["Send the OTP before the deadline", "Reply and ask whether it is real", "Do not send it; contact the college independently"], correct: 2, explanation: "An OTP is a secret login or transaction code. A real college administrator does not need it. Verify the alleged problem through an official contact you find yourself." }
  },
  {
    id: "payments", title: "Safe Digital Payments", subtitle: "Protect every UPI and card action", duration: "4 minute lesson", badge: "Payment Protector",
    summary: "Digital payment scams often turn a simple refund or reward into an outgoing transfer. Understanding the direction of money is your strongest defence.",
    points: [
      { title: "Receiving needs no PIN", text: "You never need to enter a UPI PIN or approve a collect request to receive money." },
      { title: "Read the approval screen", text: "Check whether the app says Pay, Collect, Send or Receive and confirm the exact amount." },
      { title: "Use official support", text: "Find support inside the app or on the official site; do not trust numbers sent by strangers." }
    ],
    quiz: { question: "A stranger says you must enter your UPI PIN to receive a ₹500 refund. What should you do?", options: ["Enter the PIN because it is a refund", "Decline; a PIN is not needed to receive money", "Ask them to increase the refund first"], correct: 1, explanation: "Entering your UPI PIN authorizes money to leave your account. A genuine incoming payment does not require it." }
  },
  {
    id: "passwords", title: "Passwords & Account Security", subtitle: "Make one breach stay one breach", duration: "5 minute lesson", badge: "Password Pro",
    summary: "Strong account security combines unique passwords, two-factor authentication and quick recovery habits. You do not need to remember dozens of complex secrets yourself.",
    points: [
      { title: "Make every password unique", text: "Reused passwords let attackers unlock many accounts after just one website breach." },
      { title: "Use a password manager", text: "A reputable manager creates and stores long, unique passwords so you do not have to memorize them." },
      { title: "Add a second factor", text: "2FA adds another barrier even if your password leaks. Protect your primary email first." }
    ],
    quiz: { question: "Which habit gives the best protection if one website leaks your password?", options: ["Using the same strong password everywhere", "A unique password for each account plus 2FA", "Changing your profile photo regularly"], correct: 1, explanation: "Unique passwords prevent credential reuse across sites, while 2FA adds another check if a password is exposed." }
  },
  {
    id: "privacy", title: "Privacy & Digital Footprint", subtitle: "Share less, protect more", duration: "4 minute lesson", badge: "Privacy Guardian",
    summary: "Small pieces of public information can be combined to impersonate you, guess recovery answers or make a scam feel personally convincing.",
    points: [
      { title: "Limit personal details", text: "Review who can see your phone number, birth date, location, college schedule and daily routine." },
      { title: "Audit app permissions", text: "Remove camera, microphone, contacts and location access that an app does not genuinely need." },
      { title: "Think before posting", text: "Photos can reveal IDs, tickets, addresses and location metadata even when the caption says little." }
    ],
    quiz: { question: "Which change most reduces your public digital footprint?", options: ["Posting your daily location for close friends only without reviewing who they are", "Making every profile public to look transparent", "Reviewing audiences and removing unnecessary personal details"], correct: 2, explanation: "Regularly reviewing visibility and removing exposed details reduces the information available for impersonation and targeted scams." }
  },
  {
    id: "social", title: "Social Engineering", subtitle: "Recognize manipulation, not just malware", duration: "5 minute lesson", badge: "Social Shield",
    summary: "Social engineering targets human trust rather than technical systems. Attackers adapt their story to your emotions, relationships and situation.",
    points: [
      { title: "Authority is not verification", text: "Someone claiming to be police, a principal or a bank officer still needs independent identity verification." },
      { title: "Secrecy is a warning", text: "A request not to tell family, your bank or college is designed to isolate you from help." },
      { title: "Create a pause phrase", text: "Tell yourself: I will verify this separately. A legitimate organization will respect a careful response." }
    ],
    quiz: { question: "A caller claiming to be from the police asks you to keep the investigation secret and transfer money. What is the safest step?", options: ["Follow instructions to avoid arrest", "Keep talking so they do not get angry", "End the call and verify through an official number"], correct: 2, explanation: "Threats, secrecy and payment demands are classic social engineering. End the conversation and independently contact the organization." }
  }
];

var SAFETY_ITEMS = [
  { id: "email-password", label: "My primary email has a unique password" },
  { id: "important-2fa", label: "2FA is on for email and banking" },
  { id: "auto-updates", label: "Automatic security updates are enabled" },
  { id: "permissions", label: "I reviewed app permissions this month" },
  { id: "payment-verify", label: "I verify unexpected payment requests" },
  { id: "screen-lock", label: "My devices use a strong screen lock" }
];

var STORAGE_KEY = "cybertrust-progress-v1";
function defaultProgress() {
  return { completedLessons: [], quizAnswers: {}, trustScore: null, checklist: [], simulatorBest: 0 };
}
function loadProgress() {
  var fallback = defaultProgress();
  if (typeof window === "undefined") return fallback;
  try {
    var parsed = JSON.parse(window.localStorage.getItem(STORAGE_KEY) || "null");
    if (!parsed || typeof parsed !== "object") return fallback;
    return {
      completedLessons: Array.isArray(parsed.completedLessons) ? parsed.completedLessons.filter(function (id) { return LESSONS.some(function (lesson) { return lesson.id === id; }); }) : [],
      quizAnswers: parsed.quizAnswers && typeof parsed.quizAnswers === "object" ? parsed.quizAnswers : {},
      trustScore: typeof parsed.trustScore === "number" ? Math.max(0, Math.min(100, parsed.trustScore)) : null,
      checklist: Array.isArray(parsed.checklist) ? parsed.checklist.filter(function (id) { return SAFETY_ITEMS.some(function (item) { return item.id === id; }); }) : [],
      simulatorBest: typeof parsed.simulatorBest === "number" ? Math.max(0, Math.min(SCENARIOS.length, parsed.simulatorBest)) : 0
    };
  } catch (error) { return fallback; }
}
function saveProgress(progress) {
  if (typeof window === "undefined") return;
  try { window.localStorage.setItem(STORAGE_KEY, JSON.stringify(progress)); } catch (error) { /* Private browsing can disable storage; the app still works. */ }
}

if (typeof window !== "undefined") {
  window.CyberTrust = { analyzeMessage: analyzeMessage, checkUrl: checkUrl, calculateTrustScore: calculateTrustScore, scenarios: SCENARIOS, lessons: LESSONS };
}

if (typeof document !== "undefined" && document.getElementById("simulator")) {
  var progress = loadProgress();
  var currentScenario = 0;
  var simulatorScore = 0;
  var scenarioAnswered = false;
  var currentLesson = 0;

  function byId(id) { return document.getElementById(id); }
  function makeIcon(iconId) {
    var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("aria-hidden", "true");
    var use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#" + iconId);
    svg.appendChild(use);
    return svg;
  }
  function appendHighlightedText(container, text, highlights) {
    var position = 0;
    while (position < text.length) {
      var lower = text.toLowerCase();
      var earliest = -1;
      var matched = "";
      for (var i = 0; i < highlights.length; i++) {
        var index = lower.indexOf(highlights[i].toLowerCase(), position);
        if (index !== -1 && (earliest === -1 || index < earliest)) { earliest = index; matched = highlights[i]; }
      }
      if (earliest === -1) { container.appendChild(document.createTextNode(text.slice(position))); break; }
      if (earliest > position) container.appendChild(document.createTextNode(text.slice(position, earliest)));
      var mark = document.createElement("mark");
      mark.textContent = text.slice(earliest, earliest + matched.length);
      container.appendChild(mark);
      position = earliest + matched.length;
    }
  }
  function renderScenario() {
    var scenario = SCENARIOS[currentScenario];
    scenarioAnswered = false;
    byId("scenario-count").textContent = "Scenario " + (currentScenario + 1) + " of " + SCENARIOS.length;
    byId("sim-category").textContent = scenario.category;
    byId("sim-score").textContent = String(simulatorScore);
    byId("sim-progress").style.width = ((currentScenario + 1) / SCENARIOS.length * 100) + "%";
    byId("sim-channel-icon").textContent = scenario.channelCode;
    byId("sim-sender").textContent = scenario.sender;
    byId("sim-channel").textContent = scenario.channel;
    byId("sim-message").textContent = scenario.message;
    byId("sim-prompt").textContent = "What does your instinct say?";
    byId("sim-choices").hidden = false;
    byId("sim-feedback").hidden = true;
    byId("sim-feedback").className = "sim-feedback";
    byId("message-stage").hidden = false;
    byId("sim-complete").hidden = true;
  }
  function answerScenario(choice) {
    if (scenarioAnswered) return;
    scenarioAnswered = true;
    var scenario = SCENARIOS[currentScenario];
    var userSaysSuspicious = choice === "suspicious";
    var correct = userSaysSuspicious === scenario.isSuspicious;
    if (correct) simulatorScore++;
    byId("sim-score").textContent = String(simulatorScore);
    byId("sim-choices").hidden = true;
    byId("sim-prompt").textContent = "Here is what the message reveals.";
    var feedback = byId("sim-feedback");
    feedback.hidden = false;
    feedback.classList.add(correct ? "correct" : "incorrect");
    byId("feedback-icon").replaceChildren(makeIcon(correct ? "i-check" : "i-alert"));
    byId("feedback-title").textContent = correct ? "Good call — you read the signs correctly." : "Not quite — this one was " + (scenario.isSuspicious ? "suspicious." : "legitimate.");
    byId("feedback-explanation").textContent = scenario.explanation;
    byId("sim-tip").textContent = scenario.tip;
    var flags = byId("sim-flags");
    flags.replaceChildren();
    scenario.signals.forEach(function (signal) {
      var li = document.createElement("li");
      li.textContent = signal;
      flags.appendChild(li);
    });
    if (scenario.highlights.length) {
      byId("sim-message").textContent = "";
      appendHighlightedText(byId("sim-message"), scenario.message, scenario.highlights);
    }
    byId("next-scenario").firstChild.textContent = currentScenario === SCENARIOS.length - 1 ? "See my results" : "Next scenario";
  }
  function completeSimulator() {
    progress.simulatorBest = Math.max(progress.simulatorBest, simulatorScore);
    saveProgress(progress);
    byId("message-stage").hidden = true;
    byId("sim-complete").hidden = false;
    byId("sim-progress").style.width = "100%";
    byId("final-sim-score").textContent = String(simulatorScore);
    byId("sim-complete-copy").textContent = simulatorScore === SCENARIOS.length ? "Excellent judgement. You caught every scam and recognized every legitimate message." : simulatorScore >= 4 ? "Strong work. Review the explanations you missed, then try again to sharpen your instincts." : "Every attempt builds your scam-spotting instinct. Revisit the warning signs and try the scenarios again.";
    updateDashboard();
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-choice]"), function (button) {
    button.addEventListener("click", function () { answerScenario(button.getAttribute("data-choice")); });
  });
  byId("next-scenario").addEventListener("click", function () {
    if (currentScenario === SCENARIOS.length - 1) completeSimulator();
    else { currentScenario++; renderScenario(); }
  });
  byId("restart-sim").addEventListener("click", function () {
    currentScenario = 0;
    simulatorScore = 0;
    renderScenario();
  });

  function renderFindingList(container, findings) {
    container.replaceChildren();
    findings.forEach(function (finding) {
      var li = document.createElement("li");
      var strong = document.createElement("strong");
      strong.textContent = finding.label;
      li.appendChild(strong);
      li.appendChild(document.createTextNode(finding.detail));
      container.appendChild(li);
    });
  }
  function setMeter(element, score) { element.style.width = Math.max(score, 3) + "%"; }

  byId("analyzer-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var text = byId("message-input").value.trim();
    if (!text) return;
    var result = analyzeMessage(text);
    var container = byId("analysis-result");
    container.hidden = false;
    container.setAttribute("data-risk", result.level);
    byId("message-risk-level").textContent = result.level;
    byId("message-risk-score").textContent = String(result.score);
    setMeter(byId("message-risk-meter"), result.score);
    renderFindingList(byId("message-findings"), result.findings);
    var recommendations = byId("message-recommendations");
    recommendations.replaceChildren();
    result.recommendations.forEach(function (recommendation) {
      var li = document.createElement("li");
      li.textContent = recommendation;
      recommendations.appendChild(li);
    });
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-message-example]"), function (button) {
    button.addEventListener("click", function () {
      byId("message-input").value = MESSAGE_EXAMPLES[Number(button.getAttribute("data-message-example"))];
      byId("analyzer-form").requestSubmit();
    });
  });

  byId("url-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var text = byId("url-input").value.trim();
    if (!text) return;
    var result = checkUrl(text);
    var container = byId("url-result");
    container.hidden = false;
    container.setAttribute("data-risk", result.level);
    byId("url-risk-level").textContent = result.level;
    byId("url-risk-score").textContent = String(result.score);
    byId("checked-url").textContent = "Checked address: " + text;
    setMeter(byId("url-risk-meter"), result.score);
    renderFindingList(byId("url-findings"), result.findings);
    byId("url-advice").textContent = result.level === "High" ? "Do not open this address or enter information. Verify the service through an official app or independently found website." : result.level === "Medium" ? "Pause and verify the destination with the sender or organization before visiting. Do not enter credentials or payment details." : "No common pattern was found, but you should still verify ownership, avoid unexpected downloads and never enter sensitive information unless you initiated the visit.";
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-url-example]"), function (button) {
    button.addEventListener("click", function () {
      byId("url-input").value = URL_EXAMPLES[Number(button.getAttribute("data-url-example"))];
      byId("url-form").requestSubmit();
    });
  });

  function renderTrustQuestions() {
    var container = byId("trust-questions");
    container.replaceChildren();
    TRUST_QUESTIONS.forEach(function (question, questionIndex) {
      var fieldset = document.createElement("fieldset");
      fieldset.className = "question-block";
      var legend = document.createElement("legend");
      var number = document.createElement("span");
      number.className = "question-number";
      number.textContent = String(questionIndex + 1).padStart(2, "0");
      legend.appendChild(number);
      legend.appendChild(document.createTextNode(question.text));
      fieldset.appendChild(legend);
      var options = document.createElement("div");
      options.className = "answer-options";
      question.options.forEach(function (option, optionIndex) {
        var wrapper = document.createElement("div");
        wrapper.className = "answer-option";
        var input = document.createElement("input");
        input.type = "radio";
        input.name = "trust-" + question.id;
        input.id = "trust-" + question.id + "-" + optionIndex;
        input.value = String(option.value);
        var label = document.createElement("label");
        label.htmlFor = input.id;
        label.textContent = option.label;
        wrapper.appendChild(input);
        wrapper.appendChild(label);
        options.appendChild(wrapper);
      });
      fieldset.appendChild(options);
      container.appendChild(fieldset);
    });
  }
  function displayTrustScore(score, answers) {
    byId("trust-score-value").textContent = String(score);
    byId("score-ring").style.setProperty("--score", String(score));
    byId("trust-score-label").textContent = score >= 80 ? "Strong digital habits" : score >= 50 ? "A solid start — keep building" : "Time to strengthen your defences";
    byId("trust-score-copy").textContent = score >= 80 ? "You follow several strong safety practices. Use the suggestions below to close any remaining gaps." : score >= 50 ? "You already have useful habits. A few consistent changes can make your accounts much harder to compromise." : "Start with one or two high-impact changes rather than trying to fix everything at once.";
    var sorted = TRUST_QUESTIONS.map(function (question, index) { return { suggestion: question.suggestion, value: answers[index] }; }).sort(function (a, b) { return a.value - b.value; });
    var list = byId("trust-suggestion-list");
    list.replaceChildren();
    sorted.slice(0, 3).forEach(function (item) {
      var li = document.createElement("li");
      li.textContent = item.suggestion;
      list.appendChild(li);
    });
    byId("trust-suggestions").hidden = false;
  }
  byId("trust-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var answers = TRUST_QUESTIONS.map(function (question) {
      var checked = document.querySelector('input[name="trust-' + question.id + '"]:checked');
      return checked ? Number(checked.value) : null;
    });
    if (answers.some(function (answer) { return answer === null; })) {
      byId("trust-error").hidden = false;
      return;
    }
    byId("trust-error").hidden = true;
    var score = calculateTrustScore(answers);
    progress.trustScore = score;
    saveProgress(progress);
    displayTrustScore(score, answers);
    updateDashboard();
  });

  function renderLessonList() {
    var list = byId("lesson-list");
    list.replaceChildren();
    LESSONS.forEach(function (lesson, index) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "lesson-tab";
      button.id = "lesson-tab-" + lesson.id;
      button.setAttribute("role", "tab");
      button.setAttribute("aria-selected", index === currentLesson ? "true" : "false");
      button.setAttribute("aria-controls", "lesson-content");
      var number = document.createElement("span");
      number.className = "lesson-tab-number";
      number.textContent = String(index + 1).padStart(2, "0");
      var copy = document.createElement("span");
      var strong = document.createElement("strong");
      strong.textContent = lesson.title;
      var small = document.createElement("small");
      small.textContent = lesson.subtitle;
      copy.appendChild(strong);
      copy.appendChild(small);
      button.appendChild(number);
      button.appendChild(copy);
      if (progress.completedLessons.indexOf(lesson.id) !== -1) button.appendChild(makeIcon("i-check"));
      button.lastChild && button.lastChild.tagName === "svg" && button.lastChild.classList.add("lesson-done");
      button.addEventListener("click", function () { currentLesson = index; renderLessonList(); renderLesson(); });
      button.addEventListener("keydown", function (event) {
        if (event.key !== "ArrowRight" && event.key !== "ArrowLeft" && event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
        event.preventDefault();
        var direction = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : -1;
        currentLesson = (currentLesson + direction + LESSONS.length) % LESSONS.length;
        renderLessonList();
        renderLesson();
        byId("lesson-tab-" + LESSONS[currentLesson].id).focus();
      });
      list.appendChild(button);
    });
  }
  function renderQuiz(lesson) {
    byId("quiz-question").textContent = lesson.quiz.question;
    var options = byId("quiz-options");
    options.replaceChildren();
    var selected = typeof progress.quizAnswers[lesson.id] === "number" ? progress.quizAnswers[lesson.id] : null;
    lesson.quiz.options.forEach(function (option, index) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "quiz-option";
      button.disabled = selected !== null;
      var letter = document.createElement("span");
      letter.className = "quiz-option-letter";
      letter.textContent = String.fromCharCode(65 + index);
      button.appendChild(letter);
      button.appendChild(document.createTextNode(option));
      if (selected !== null) {
        if (index === lesson.quiz.correct) button.classList.add("correct-answer");
        if (index === selected && selected !== lesson.quiz.correct) button.classList.add("wrong-answer");
      }
      button.addEventListener("click", function () {
        progress.quizAnswers[lesson.id] = index;
        saveProgress(progress);
        renderQuiz(lesson);
        updateDashboard();
      });
      options.appendChild(button);
    });
    var feedback = byId("quiz-feedback");
    feedback.hidden = selected === null;
    feedback.replaceChildren();
    if (selected !== null) {
      var strong = document.createElement("strong");
      strong.textContent = selected === lesson.quiz.correct ? "Correct — well done." : "Not quite — here is the safer answer.";
      feedback.appendChild(strong);
      feedback.appendChild(document.createTextNode(lesson.quiz.explanation));
    }
  }
  function renderLesson() {
    var lesson = LESSONS[currentLesson];
    byId("lesson-number").textContent = String(currentLesson + 1).padStart(2, "0");
    byId("lesson-duration").textContent = lesson.duration;
    byId("lesson-title").textContent = lesson.title;
    byId("lesson-summary").textContent = lesson.summary;
    var isComplete = progress.completedLessons.indexOf(lesson.id) !== -1;
    byId("lesson-badge").hidden = !isComplete;
    byId("complete-lesson").classList.toggle("is-complete", isComplete);
    byId("complete-lesson").replaceChildren(makeIcon(isComplete ? "i-trophy" : "i-check"), document.createTextNode(isComplete ? "Lesson completed" : "Mark lesson complete"));
    var points = byId("lesson-points");
    points.replaceChildren();
    lesson.points.forEach(function (point, index) {
      var row = document.createElement("div");
      row.className = "lesson-point";
      var number = document.createElement("span");
      number.textContent = "0" + (index + 1);
      var copy = document.createElement("div");
      var strong = document.createElement("strong");
      strong.textContent = point.title;
      var p = document.createElement("p");
      p.textContent = point.text;
      copy.appendChild(strong);
      copy.appendChild(p);
      row.appendChild(number);
      row.appendChild(copy);
      points.appendChild(row);
    });
    renderQuiz(lesson);
    byId("lesson-content").setAttribute("aria-labelledby", "lesson-tab-" + lesson.id);
  }
  byId("complete-lesson").addEventListener("click", function () {
    var id = LESSONS[currentLesson].id;
    var index = progress.completedLessons.indexOf(id);
    if (index === -1) progress.completedLessons.push(id);
    else progress.completedLessons.splice(index, 1);
    saveProgress(progress);
    renderLessonList();
    renderLesson();
    updateDashboard();
  });

  function renderChecklist() {
    var container = byId("safety-checklist");
    container.replaceChildren();
    SAFETY_ITEMS.forEach(function (item) {
      var wrapper = document.createElement("div");
      wrapper.className = "check-item";
      var input = document.createElement("input");
      input.type = "checkbox";
      input.id = "check-" + item.id;
      input.checked = progress.checklist.indexOf(item.id) !== -1;
      var label = document.createElement("label");
      label.htmlFor = input.id;
      var check = document.createElement("span");
      check.className = "custom-check";
      check.appendChild(makeIcon("i-check"));
      label.appendChild(check);
      label.appendChild(document.createTextNode(item.label));
      input.addEventListener("change", function () {
        var index = progress.checklist.indexOf(item.id);
        if (input.checked && index === -1) progress.checklist.push(item.id);
        if (!input.checked && index !== -1) progress.checklist.splice(index, 1);
        saveProgress(progress);
        updateDashboard();
      });
      wrapper.appendChild(input);
      wrapper.appendChild(label);
      container.appendChild(wrapper);
    });
  }
  function updateDashboard() {
    byId("dash-lessons").replaceChildren(document.createTextNode(String(progress.completedLessons.length)));
    var total = document.createElement("span");
    total.textContent = "/" + LESSONS.length;
    byId("dash-lessons").appendChild(total);
    var answered = LESSONS.filter(function (lesson) { return typeof progress.quizAnswers[lesson.id] === "number"; });
    var correct = answered.filter(function (lesson) { return progress.quizAnswers[lesson.id] === lesson.quiz.correct; }).length;
    byId("dash-quiz").textContent = answered.length ? correct + "/" + LESSONS.length : "—";
    byId("dash-trust").textContent = progress.trustScore === null ? "—" : progress.trustScore + "/100";
    byId("dash-sim").textContent = progress.simulatorBest ? progress.simulatorBest + "/" + SCENARIOS.length : "—";
    byId("lab-progress-count").textContent = progress.completedLessons.length + "/" + LESSONS.length;
    byId("checklist-count").textContent = progress.checklist.length + "/" + SAFETY_ITEMS.length + " done";
    byId("checklist-progress").style.width = (progress.checklist.length / SAFETY_ITEMS.length * 100) + "%";
    var badgeGrid = byId("badge-grid");
    badgeGrid.replaceChildren();
    LESSONS.forEach(function (lesson) {
      var badge = document.createElement("div");
      var earned = progress.completedLessons.indexOf(lesson.id) !== -1;
      badge.className = "achievement-badge" + (earned ? " earned" : "");
      var inner = document.createElement("div");
      inner.appendChild(makeIcon(earned ? "i-trophy" : "i-lock"));
      var name = document.createElement("span");
      name.textContent = earned ? lesson.badge : "Locked";
      inner.appendChild(name);
      badge.appendChild(inner);
      badgeGrid.appendChild(badge);
    });
    byId("badge-empty").hidden = progress.completedLessons.length > 0;
  }
  byId("reset-progress").addEventListener("click", function () {
    if (!window.confirm("Reset your CyberTrust lesson, quiz, checklist and score progress on this device?")) return;
    progress = defaultProgress();
    saveProgress(progress);
    byId("trust-form").reset();
    byId("trust-score-value").textContent = "—";
    byId("score-ring").style.setProperty("--score", "0");
    byId("trust-score-label").textContent = "Your score will appear here";
    byId("trust-score-copy").textContent = "Be honest — this is about finding your next improvement, not being perfect.";
    byId("trust-suggestions").hidden = true;
    renderChecklist();
    renderLessonList();
    renderLesson();
    currentScenario = 0;
    simulatorScore = 0;
    renderScenario();
    updateDashboard();
  });

  renderScenario();
  renderTrustQuestions();
  renderLessonList();
  renderLesson();
  renderChecklist();
  updateDashboard();
}
