"""Deterministic high-fidelity lexicons and statistical samplers for libwebgrep-corpus.

Zero external data dependencies (no /usr/share/dict, no network): every token table
is deterministically constructed in-memory so generated corpora are 100% bit-for-bit
reproducible across hosts and OSes.
"""

from __future__ import annotations

import math
import random
from typing import List, Sequence, Tuple

GENERATOR_VERSION = "1.2.0"
DEFAULT_SEED = 0x5745_4247_5245_5001  # "WEBGREP\x01"

# ---------------------------------------------------------------------------
# Core authentic English words (top frequency ranks + Victorian/narrative/tech)
# ---------------------------------------------------------------------------

ENGLISH_CORE_HIGH: Tuple[str, ...] = (
    "the", "of", "and", "to", "a", "in", "that", "is", "was", "he",
    "for", "it", "with", "as", "his", "on", "be", "at", "by", "i",
    "this", "had", "not", "are", "but", "from", "or", "have", "an", "they",
    "which", "one", "you", "were", "all", "her", "she", "there", "would", "their",
    "we", "him", "been", "has", "when", "who", "will", "no", "more", "if",
    "out", "so", "up", "said", "what", "its", "about", "than", "into", "them",
    "can", "only", "other", "time", "new", "some", "could", "these", "two", "may",
    "first", "then", "do", "any", "like", "my", "now", "over", "such", "our",
    "man", "me", "even", "most", "made", "after", "also", "did", "many", "before",
    "must", "through", "back", "years", "where", "much", "your", "well", "down", "should",
    "because", "each", "just", "those", "people", "mr", "how", "too", "little", "state",
    "good", "very", "make", "world", "still", "own", "see", "men", "work", "long",
    "get", "here", "between", "both", "life", "being", "under", "never", "day", "same",
    "another", "know", "while", "last", "might", "us", "great", "old", "year", "off",
    "come", "since", "against", "go", "came", "right", "used", "take", "three", "himself",
    "few", "house", "use", "during", "without", "again", "place", "around", "however", "home",
    "small", "found", "thought", "went", "say", "part", "once", "general", "high", "upon",
    "every", "dont", "does", "got", "left", "number", "course", "until", "always", "away",
    "something", "fact", "though", "water", "less", "public", "put", "think", "almost", "hand",
    "enough", "far", "took", "head", "yet", "night", "told", "room", "looked", "eyes",
    "door", "voice", "morning", "street", "light", "letter", "paper", "case", "mind", "face",
    "window", "table", "chair", "fire", "lamp", "fog", "rain", "wind", "carriage", "train",
    "station", "bridge", "river", "clock", "bell", "shadow", "silence", "secret", "truth", "doubt",
    "reason", "evidence", "clue", "witness", "doctor", "inspector", "detective", "client", "friend", "stranger",
)

ENGLISH_VERBS: Tuple[str, ...] = (
    "accept", "account", "achieve", "acknowledge", "acquire", "adapt", "address", "adjust",
    "admit", "adopt", "advance", "advise", "affect", "afford", "agree", "allow",
    "alter", "analyze", "announce", "answer", "anticipate", "appear", "apply", "appoint",
    "appreciate", "approach", "approve", "argue", "arise", "arrange", "arrest", "arrive",
    "ascend", "ask", "assemble", "assert", "assess", "assign", "assist", "assume",
    "assure", "attach", "attempt", "attend", "attract", "avoid", "await", "awake",
    "balance", "banish", "bargain", "bear", "beat", "become", "begin", "behave",
    "believe", "belong", "bend", "betray", "bind", "blame", "bleed", "bless",
    "block", "boast", "borrow", "bother", "bound", "break", "breathe", "bring",
    "broadcast", "build", "burn", "burst", "bury", "calculate", "call", "calm",
    "cancel", "capture", "care", "carry", "carve", "cast", "catch", "cause",
    "cease", "celebrate", "challenge", "change", "charge", "chase", "check", "cherish",
    "choose", "circle", "claim", "clarify", "clasp", "clean", "clear", "climb",
    "cling", "close", "collect", "combine", "comfort", "command", "commence", "comment",
    "commit", "compare", "compel", "compete", "complain", "complete", "compose", "comprehend",
    "conceal", "conceive", "concentrate", "concern", "conclude", "condemn", "conduct", "confess",
    "confide", "confirm", "confront", "confuse", "connect", "conquer", "consent", "conserve",
    "consider", "consist", "console", "conspire", "constitute", "construct", "consult", "consume",
    "contact", "contain", "contemplate", "contend", "continue", "contract", "contrast", "contribute",
    "control", "converse", "convert", "convey", "convict", "convince", "cooperate", "copy",
    "correct", "correspond", "count", "counter", "cover", "crack", "craft", "create",
    "creep", "criticize", "cross", "crowd", "crush", "cry", "cultivate", "cure",
    "curl", "cut", "damage", "dance", "dare", "darken", "dash", "debate",
    "deceive", "decide", "declare", "decline", "decorate", "decrease", "dedicate", "deduce",
    "defeat", "defend", "defer", "define", "defy", "delay", "delegate", "deliberate",
    "delight", "deliver", "demand", "demonstrate", "deny", "depart", "depend", "depict",
    "deposit", "deprive", "derive", "descend", "describe", "desert", "deserve", "design",
    "desire", "despair", "destroy", "detach", "detail", "detain", "detect", "determine",
    "develop", "devise", "devote", "diagnose", "dictate", "differ", "digest", "diminish",
    "dine", "direct", "disappear", "disappoint", "discard", "discern", "discipline", "disclose",
    "disconnect", "discover", "discuss", "disguise", "dismiss", "dispatch", "display", "dispose",
    "dispute", "disregard", "disrupt", "dissolve", "distinguish", "distort", "distract", "distribute",
    "disturb", "diverge", "divert", "divide", "document", "dominate", "donate", "doubt",
    "draft", "drag", "drain", "draw", "dread", "dream", "dress", "drift",
    "drink", "drive", "drop", "drown", "dwell", "earn", "echo", "edit",
    "educate", "elaborate", "elect", "elevate", "eliminate", "embrace", "emerge", "emit",
    "emphasize", "employ", "enable", "enclose", "encounter", "encourage", "endure", "enforce",
    "engage", "engrave", "enhance", "enjoy", "enlarge", "enlighten", "enquire", "enrich",
    "enroll", "ensure", "enter", "entertain", "entitle", "entrust", "enumerate", "envelop",
    "envision", "equal", "equip", "erase", "erect", "escape", "escort", "establish",
    "estimate", "evade", "evaluate", "evaporate", "evoke", "evolve", "examine", "exceed",
    "exchange", "excite", "exclaim", "exclude", "excuse", "execute", "exempt", "exercise",
    "exert", "exhaust", "exhibit", "exile", "exist", "expand", "expect", "expedite",
    "expel", "expend", "experience", "experiment", "explain", "explicit", "explode", "explore",
    "export", "expose", "express", "extend", "extract", "fabricate", "face", "facilitate",
    "fade", "fail", "faint", "fall", "falter", "fancy", "fasten", "fatigue",
    "favor", "fear", "feast", "feature", "feed", "feel", "feign", "fetch",
    "fight", "figure", "file", "fill", "filter", "finance", "find", "finish",
    "fire", "fix", "flash", "flee", "fling", "float", "flock", "flood",
    "flourish", "flow", "fluctuate", "flush", "flutter", "focus", "fold", "follow",
    "forbid", "force", "forecast", "foresee", "forge", "forget", "forgive", "form",
    "formulate", "forsake", "fortify", "forward", "foster", "found", "fracture", "frame",
    "free", "freeze", "frequent", "frighten", "frown", "frustrate", "fulfill", "fumble",
    "function", "fund", "furnish", "further", "gain", "gallop", "gamble", "gather",
    "gauge", "gaze", "generate", "gesture", "glance", "glare", "gleam", "glide",
    "glimpse", "glitter", "glow", "gnaw", "govern", "grab", "grace", "grade",
    "grant", "grasp", "gratify", "graze", "greet", "grieve", "grind", "grip",
    "groan", "grope", "ground", "group", "grow", "growl", "grumble", "guarantee",
    "guard", "guess", "guide", "halt", "hammer", "hamper", "hand", "handle",
    "hang", "happen", "harbor", "harden", "harm", "harmonize", "harness", "harvest",
    "hasten", "hatch", "hate", "haul", "haunt", "hazard", "heal", "heap",
    "hear", "hearten", "heat", "heave", "heed", "heighten", "help", "herald",
    "hesitate", "hide", "highlight", "hinder", "hint", "hire", "hiss", "hit",
    "hoard", "hoist", "hold", "hollow", "honor", "hook", "hope", "hover",
    "howl", "huddle", "hum", "humble", "humor", "hunch", "hunt", "hurl",
    "hurry", "hurt", "hush", "identify", "idle", "ignite", "ignore", "illuminate",
    "illustrate", "imagine", "imitate", "immerse", "immigrate", "impair", "impart", "impede",
    "impel", "implement", "implicate", "implore", "imply", "import", "impose", "impress",
    "imprint", "imprison", "improve", "improvise", "inaugurate", "incite", "incline", "include",
    "incorporate", "increase", "incur", "indicate", "indict", "induce", "indulge", "infer",
    "infiltrate", "inflate", "inflict", "influence", "inform", "infringe", "infuse", "inhabit",
    "inhale", "inherit", "inhibit", "initiate", "inject", "injure", "inquire", "inscribe",
    "insert", "insinuate", "insist", "inspect", "inspire", "install", "instigate", "instill",
    "institute", "instruct", "insulate", "insult", "insure", "integrate", "intend", "intensify",
    "interact", "intercept", "interchange", "interest", "interfere", "interject", "interlock", "interpret",
    "interrogate", "interrupt", "intersect", "intervene", "interview", "intimate", "intimidate", "intrigue",
    "introduce", "intrude", "inundate", "invade", "invalidate", "invent", "invert", "invest",
    "investigate", "invigorate", "invite", "invoke", "involve", "irk", "iron", "irradiate",
    "irritate", "isolate", "issue", "itemize", "iterate", "jab", "jam", "jar",
    "jeer", "jerk", "jest", "jingle", "jog", "join", "joke", "jolt",
    "jostle", "journey", "judge", "juggle", "jump", "justify", "jut", "keen",
    "keep", "kick", "kindle", "kiss", "knead", "kneel", "knit", "knock",
    "knot", "know", "label", "labor", "lace", "lack", "lag", "lament",
    "lance", "land", "languish", "lap", "lapse", "lash", "last", "latch",
    "laugh", "launch", "launder", "lavish", "lay", "lead", "leak", "lean",
    "leap", "learn", "lease", "leave", "lecture", "leer", "legislate", "lend",
    "lengthen", "lessen", "let", "level", "lever", "levy", "liberate", "license",
    "lick", "lie", "lift", "light", "lighten", "like", "liken", "limit",
    "limp", "line", "linger", "link", "liquidate", "list", "listen", "litigate",
    "live", "load", "loaf", "loan", "loathe", "lobby", "localize", "locate",
    "lock", "lodge", "loft", "log", "loiter", "loll", "long", "look",
    "loom", "loop", "loose", "loosen", "loot", "lop", "lord", "lose",
    "lounge", "love", "lower", "lubricate", "lug", "lull", "lumber", "lump",
    "lunge", "lurch", "lure", "lurk", "luster", "magnify", "mail", "maim",
    "maintain", "make", "malign", "manage", "mandate", "maneuver", "mangle", "manifest",
    "manipulate", "manufacture", "map", "mar", "march", "margin", "mark", "market",
    "maroon", "marry", "marshal", "marvel", "mash", "mask", "mass", "master",
    "match", "mate", "materialize", "matter", "mature", "maul", "maximize", "mean",
    "meander", "measure", "meddle", "mediate", "meditate", "meet", "meld", "mellow",
    "melt", "memorize", "menace", "mend", "mention", "mentor", "merge", "merit",
    "mesh", "mesmerize", "mess", "meter", "migrate", "milk", "mill", "mime",
    "mimic", "mince", "mind", "mine", "mingle", "minimize", "mint", "mire",
    "mirror", "misbehave", "miscalculate", "misconstrue", "misdirect", "misfire", "misguide", "mishandle",
    "misinform", "misinterpret", "misjudge", "mislay", "mislead", "mismanage", "misplace", "misprint",
    "misquote", "misread", "misrepresent", "miss", "misspell", "misstate", "mistake", "mistrust",
    "misunderstand", "misuse", "mitigate", "mix", "moan", "mob", "mobilize", "mock",
    "model", "moderate", "modernize", "modify", "modulate", "moisten", "mold", "mollify",
    "molt", "monitor", "monopolize", "moor", "mope", "moralize", "mortgage", "mortify",
    "motion", "motivate", "motor", "mottle", "mound", "mount", "mourn", "mouse",
    "mouth", "move", "mow", "muddle", "muffle", "mug", "mulch", "mull",
    "multiply", "mumble", "munch", "murder", "murmur", "muscle", "muse", "mush",
    "muster", "mutate", "mute", "mutilate", "mutiny", "mutter", "muzzle", "mystify",
    "nab", "nag", "nail", "name", "nap", "narrate", "narrow", "nationalize",
    "navigate", "near", "necessitate", "neck", "need", "needle", "negate", "neglect",
    "negotiate", "neigh", "neighbor", "nest", "nestle", "net", "nettle", "network",
    "neutralize", "nibble", "nick", "nickname", "niggle", "nip", "nitpick", "nod",
    "nominate", "normalize", "nose", "notch", "note", "notify", "nourish", "nudge",
    "nullify", "numb", "number", "nurse", "nurture", "nuzzle", "obey", "object",
    "obligate", "oblige", "obliterate", "obscure", "observe", "obsess", "obstruct", "obtain",
    "obviate", "occasion", "occlude", "occupy", "occur", "offend", "offer", "officiate",
    "offset", "ogle", "oil", "omit", "ooze", "open", "operate", "opine",
    "oppose", "oppress", "opt", "optimize", "orbit", "orchestrate", "ordain", "order",
    "organize", "orient", "originate", "ornament", "oscillate", "ostracize", "oust", "outbid",
    "outclass", "outdistance", "outdo", "outfit", "outflank", "outgrow", "outlast", "outlaw",
    "outline", "outlive", "outmaneuver", "outnumber", "outpace", "outperform", "output", "outrage",
    "outrank", "outrun", "outsell", "outshine", "outsmart", "outsource", "outstrip", "outweigh",
    "outwit", "overact", "overawe", "overbalance", "overbear", "overbid", "overburden", "overcast",
    "overcharge", "overcloud", "overcome", "overcompensate", "overcook", "overcrowd", "overdo", "overdose",
    "overdraw", "overdress", "overdrive", "overeat", "overemphasize", "overestimate", "overexpose", "overextend",
    "overflow", "overfly", "overgrow", "overhang", "overhaul", "overhear", "overheat", "overindulge",
    "overlap", "overlay", "overload", "overlook", "overpay", "overplay", "overpopulate", "overpower",
    "overprice", "overproduce", "overrate", "overreach", "overreact", "override", "overrule", "overrun",
    "oversee", "oversell", "overshadow", "overshoot", "oversimplify", "oversleep", "overspend", "overstate",
    "overstay", "overstep", "overstock", "overstrain", "overstretch", "overtake", "overtax", "overthrow",
    "overtime", "overtone", "overtop", "overturn", "overuse", "overvalue", "overwhelm", "overwork",
    "owe", "own", "oxidize", "pace", "pacify", "pack", "package", "pad",
    "paddle", "padlock", "page", "pain", "paint", "pair", "palaver", "pale",
    "pall", "palliate", "palm", "palpitate", "pamper", "pan", "pander", "panel",
    "pang", "panic", "pant", "paper", "parade", "paralyze", "paraphrase", "parcel",
    "parch", "pardon", "pare", "park", "parley", "parody", "parole", "parrot",
    "parry", "parse", "part", "partake", "participate", "partition", "partner", "pass",
    "paste", "pasteurize", "pasture", "pat", "patch", "patent", "patrol", "patronize",
    "patter", "pattern", "pause", "pave", "paw", "pawn", "pay", "peak",
    "peal", "peck", "pedal", "peddle", "peek", "peel", "peep", "peer",
    "peg", "pelt", "pen", "penalize", "pencil", "pend", "penetrate", "pension",
    "people", "pepper", "perceive", "perch", "percolate", "perfect", "perforate", "perform",
    "perfume", "peril", "perish", "perjure", "perk", "permeate", "permit", "perpetrate",
    "perpetuate", "perplex", "persecute", "persevere", "persist", "personalize", "personify", "perspire",
    "persuade", "pertain", "perturb", "peruse", "pervade", "pervert", "pester", "pet",
    "petition", "petrify", "phase", "philosophize", "phone", "photocopy", "photograph", "phrase",
    "pick", "picket", "pickle", "picnic", "picture", "piddle", "piece", "pierce",
    "pigeonhole", "piggyback", "pile", "pilfer", "pillage", "pillar", "pillow", "pilot",
    "pimp", "pin", "pinch", "pine", "ping", "pinion", "pink", "pinpoint",
    "pioneer", "pip", "pipe", "pique", "pirate", "pirouette", "pit", "pitch",
    "pity", "pivot", "placate", "place", "plagiarize", "plague", "plain", "plait",
    "plan", "plane", "plank", "plant", "plaster", "plate", "plateau", "play",
    "plead", "please", "pleat", "pledge", "plight", "plod", "plop", "plot",
    "plow", "pluck", "plug", "plumb", "plume", "plummet", "plump", "plunder",
    "plunge", "pluralize", "ply", "poach", "pocket", "pod", "point", "poise",
    "poison", "poke", "polarize", "pole", "police", "polish", "poll", "pollinate",
    "pollute", "pommel", "ponder", "pontificate", "pony", "pool", "pop", "popularize",
    "populate", "pore", "port", "portend", "portion", "portray", "pose", "posit",
    "position", "possess", "post", "postdate", "postpone", "postulate", "posture", "pot",
    "potter", "pouch", "poultice", "pounce", "pound", "pour", "pout", "powder",
    "power", "practice", "praise", "prance", "prank", "prate", "prattle", "pray",
    "preach", "prearrange", "precede", "precipitate", "preclude", "preconceive", "predate", "predestine",
    "predetermine", "predicate", "predict", "predispose", "predominate", "preempt", "preen", "preface",
    "prefer", "prefigure", "prefix", "preheat", "prejudge", "prejudice", "preload", "premeditate",
    "premier", "premiere", "premise", "preoccupy", "preordain", "prepackage", "prepare", "prepay",
    "preponderate", "prepossess", "presage", "prescribe", "present", "preserve", "preside", "press",
    "pressure", "pressurize", "presume", "presuppose", "pretend", "pretest", "prevail", "prevaricate",
    "prevent", "preview", "prey", "price", "prick", "prickle", "pride", "primp",
    "print", "prioritize", "prise", "privatize", "privilege", "prize", "probe", "proceed",
    "process", "proclaim", "procrastinate", "procreate", "proctor", "procure", "prod", "produce",
    "profane", "profess", "proffer", "profile", "profit", "prognosticate", "program", "progress",
    "prohibit", "project", "proliferate", "prolong", "promenade", "promise", "promote", "prompt",
    "promulgate", "prong", "pronounce", "proof", "proofread", "prop", "propagate", "propel",
    "prophesy", "propitiate", "propose", "propound", "prorate", "proscribe", "prosecute", "proselytize",
    "prospect", "prosper", "prostitute", "prostrate", "protect", "protest", "protract", "protrude",
    "prove", "provide", "provision", "provoke", "prowl", "prune", "pry", "publicize",
    "publish", "pucker", "puddle", "puff", "pull", "pullulate", "pulp", "pulsate",
    "pulse", "pulverize", "pummel", "pump", "pun", "punch", "punctuate", "puncture",
    "punish", "punt", "purchase", "puree", "purge", "purify", "purl", "purloin",
    "purple", "purport", "purpose", "purr", "purse", "pursue", "purvey", "push",
    "pussyfoot", "put", "putrefy", "putt", "putter", "puzzle", "pyramid", "quack",
    "quadruple", "quaff", "quail", "quake", "qualify", "quantify", "quarantine", "quarrel",
    "quarry", "quarter", "quash", "quaver", "queer", "quell", "quench", "query",
    "quest", "question", "queue", "quibble", "quicken", "quiet", "quieten", "quill",
    "quilt", "quip", "quirk", "quit", "quiver", "quiz", "quote", "race",
    "rack", "radiate", "radicalize", "radio", "raffle", "raft", "rag", "rage",
    "raid", "rail", "rain", "raise", "rake", "rally", "ram", "ramble",
    "ramify", "ramp", "rampage", "ranch", "randomize", "range", "rank", "rankle",
    "ransack", "ransom", "rant", "rap", "rappel", "rarefy", "rasp", "rat",
    "rate", "ratify", "ration", "rationalize", "rattle", "ravage", "rave", "ravel",
    "ravish", "ray", "raze", "reach", "react", "reactivate", "read", "readjust",
    "readmit", "ready", "reaffirm", "realign", "realize", "reallocate", "ream", "reanimate",
    "reap", "reappear", "reapply", "reappoint", "reappraise", "rear", "rearm", "rearrange",
    "reason", "reassemble", "reassert", "reassess", "reassign", "reassure", "reawaken", "rebel",
    "rebind", "reboot", "rebound", "rebuff", "rebuild", "rebuke", "rebut", "recalculate",
    "recall", "recant", "recap", "recapitulate", "recapture", "recast", "recede", "receipt",
    "receive", "recess", "recharge", "reciprocate", "recite", "reckon", "reclaim", "reclassify",
    "recline", "recognize", "recoil", "recollect", "recombine", "recommence", "recommend", "recommit",
    "recompense", "reconcile", "recondition", "reconfigure", "reconfirm", "reconnect", "reconnoiter", "reconquer",
    "reconsider", "reconstitute", "reconstruct", "reconvene", "reconvert", "record", "recount", "recoup",
    "recover", "recreate", "recriminate", "recruit", "rectify", "recuperate", "recur", "recycle",
    "redact", "redden", "redeem", "redefine", "redeploy", "redesign", "redevelop", "redirect",
    "rediscover", "redistribute", "redistrict", "redo", "redouble", "redound", "redraft", "redraw",
    "redress", "reduce", "reduplicate", "reef", "reek", "reel", "reelect", "reenact",
    "reenter", "reestablish", "reevaluate", "reexamine", "refashion", "refer", "referee", "reference",
    "refill", "refinance", "refine", "refinish", "refit", "reflect", "refloat", "refocus",
    "reforest", "reform", "reformat", "reformulate", "refract", "refrain", "refresh", "refrigerate",
    "refuel", "refund", "refurbish", "refurnish", "refuse", "refute", "regain", "regale",
    "regard", "regenerate", "regiment", "register", "regress", "regret", "regroup", "regularize",
    "regulate", "regurgitate", "rehabilitate", "rehash", "rehear", "rehearse", "reheat", "rehire",
    "rehouse", "reign", "reignite", "reimburse", "reimpose", "rein", "reincarnate", "reinforce",
    "reinsert", "reinstate", "reinsure", "reintegrate", "reinterpret", "reintroduce", "reinvent", "reinvest",
    "reinvigorate", "reissue", "reiterate", "reject", "rejigger", "rejoice", "rejoin", "rejudge",
    "rejuvenate", "rekindle", "relabel", "relapse", "relate", "relaunch", "relax", "relay",
    "relearn", "release", "relegate", "relent", "relieve", "relight", "reline", "relinquish",
    "relish", "relive", "reload", "relocate", "rely", "remake", "remain", "remainder",
    "remand", "remark", "remarry", "remaster", "rematch", "remediate", "remedy", "remember",
    "remind", "reminisce", "remit", "remix", "remodel", "remold", "remonstrate", "remount",
    "remove", "remunerate", "rename", "rend", "render", "rendezvous", "renege", "renegotiate",
    "renew", "renounce", "renovate", "rent", "reopen", "reorder", "reorganize", "reorient",
    "repack", "repackage", "repaint", "repair", "repatriate", "repay", "repeal", "repeat",
    "repel", "repent", "rephrase", "replace", "replant", "replay", "replenish", "replicate",
    "reply", "repopulate", "report", "repose", "reposition", "repossess", "reprehend", "represent",
    "repress", "reprieve", "reprimand", "reprint", "reproach", "reprocess", "reproduce", "reprogram",
    "reprove", "repudiate", "repulse", "repurpose", "repute", "request", "require", "requisition",
    "requite", "reread", "reroute", "rerun", "resale", "reschedule", "rescind", "rescue",
    "reseal", "research", "reseat", "resect", "resell", "resemble", "resent", "reserve",
    "reset", "resettle", "reshape", "reshoot", "reshuffle", "reside", "resign", "resist",
    "resize", "resole", "resolve", "resonate", "resort", "resound", "resource", "respect",
    "respire", "respite", "respond", "rest", "restart", "restate", "restock", "restore",
    "restrain", "restrict", "restring", "restructure", "resubmit", "result", "resume", "resupply",
    "resurface", "resurrect", "resuscitate", "retail", "retain", "retake", "retaliate", "retard",
    "retch", "retell", "retest", "rethink", "retire", "retitle", "retool", "retort",
    "retouch", "retrace", "retract", "retrain", "retranslate", "retransmit", "retread", "retreat",
    "retrench", "retrieve", "retrofit", "retrogress", "retry", "return", "retype", "reunify",
    "reunite", "reuse", "rev", "revalue", "revamp", "reveal", "revel", "revenge",
    "reverberate", "revere", "reverse", "revert", "review", "revile", "revise", "revisit",
    "revitalize", "revive", "revoke", "revolt", "revolutionize", "revolve", "reward", "rewash",
    "reweigh", "rewind", "rewire", "reword", "rework", "rewrap", "rewrite", "rhyme",
    "rib", "ribbon", "rice", "rick", "rid", "riddle", "ride", "ridge",
    "ridicule", "riff", "riffle", "rifle", "rift", "rig", "right", "rigidify",
    "rile", "rim", "ring", "rinse", "riot", "rip", "ripen", "riposte",
    "ripple", "rise", "risk", "ritualize", "rival", "rive", "rivet", "roam",
    "roar", "roast", "rob", "robe", "rock", "rocket", "roil", "roll",
    "romance", "romanticize", "romp", "roof", "rook", "room", "roost", "root",
    "rope", "rosin", "rot", "rotate", "rouge", "rough", "roughen", "roughhouse",
    "round", "rouse", "rout", "route", "rove", "row", "rub", "rubberneck",
    "rubberstamp", "rubbish", "ruck", "rudder", "rue", "ruff", "ruffle", "ruin",
    "rule", "rumble", "ruminate", "rummage", "rumor", "rumple", "run", "rupture",
    "rush", "rust", "rusticate", "rustle", "rut", "sabotage", "sack", "sacrifice",
    "sadden", "saddle", "safeguard", "sag", "sail", "saint", "salaam", "salivate",
    "sallow", "sally", "salt", "salute", "salvage", "salve", "sample", "sanctify",
    "sanction", "sand", "sandbag", "sandblast", "sandpaper", "sandwich", "sanitize", "sap",
    "sashay", "sass", "sate", "satiate", "satirize", "satisfy", "saturate", "sauce",
    "saunter", "saute", "savage", "save", "savor", "saw", "say", "scab",
    "scaffold", "scald", "scale", "scallop", "scalp", "scam", "scamper", "scan",
    "scandalize", "scant", "scar", "scare", "scarf", "scatter", "scavenge", "scent",
    "schedule", "scheme", "schlep", "schmooze", "school", "scoff", "scold", "scoop",
    "scoot", "scope", "scorch", "score", "scorn", "scotch", "scour", "scourge",
    "scout", "scowl", "scrabble", "scram", "scramble", "scrap", "scrape", "scratch",
    "scrawl", "scream", "screech", "screen", "screw", "scribble", "scribe", "scrimmage",
    "scrimp", "script", "scroll", "scrounge", "scrub", "scrunch", "scruple", "scrutinize",
    "scud", "scuff", "scuffle", "scull", "sculpt", "sculpture", "scum", "scupper",
    "scurry", "scuttle", "scythe", "seal", "seam", "sear", "search", "season",
    "seat", "secede", "seclude", "second", "secrete", "section", "secularize", "secure",
    "sedate", "seduce", "see", "seed", "seek", "seem", "seep", "seesaw",
    "seethe", "segment", "segregate", "seize", "select", "sell", "semaphore", "send",
    "sense", "sensitize", "sentence", "separate", "sequence", "sequester", "serenade", "serialize",
    "sermonize", "serve", "service", "set", "settle", "sever", "sew", "shack",
    "shackle", "shade", "shadow", "shaft", "shake", "shallow", "sham", "shamble",
    "shame", "shampoo", "shanghai", "shape", "share", "shark", "sharpen", "shatter",
    "shave", "shear", "sheathe", "shed", "sheer", "sheet", "shell", "shellac",
    "shelter", "shelve", "shepherd", "shield", "shift", "shimmer", "shimmy", "shin",
    "shine", "shingle", "shinny", "ship", "shipwreck", "shirk", "shirt", "shiver",
    "shoal", "shock", "shoe", "shoehorn", "shoo", "shoot", "shop", "shoplift",
    "shore", "short", "shortchange", "shortcircuit", "shorten", "shorthand", "shoulder", "shout",
    "shove", "shovel", "show", "showcase", "shower", "shred", "shriek", "shrill",
    "shrimp", "shrine", "shrink", "shrinkwrap", "shrivel", "shroud", "shrug", "shuck",
    "shudder", "shuffle", "shun", "shunt", "shush", "shut", "shutter", "shuttle",
    "shy", "sibilate", "sic", "sicken", "side", "sideline", "sideslip", "sidestep",
    "sideswipe", "sidetrack", "sidle", "siege", "sieve", "sift", "sigh", "sight",
    "sightsee", "sign", "signal", "signalize", "signify", "silence", "silhouette", "silt",
    "silver", "simmer", "simper", "simplify", "simulate", "sin", "sing", "singe",
    "single", "sink", "sip", "siphon", "sire", "sit", "site", "situate",
    "size", "sizzle", "skate", "skedaddle", "sketch", "skew", "skewer", "ski",
    "skid", "skim", "skimp", "skin", "skip", "skipper", "skirmish", "skirt",
    "skitter", "skulk", "sky", "skyrocket", "slab", "slack", "slacken", "slag",
    "slake", "slam", "slander", "slang", "slant", "slap", "slash", "slat",
    "slate", "slather", "slaughter", "slave", "slaver", "slay", "sled", "sledge",
    "sleek", "sleep", "sleepwalk", "sleet", "sleeve", "sleigh", "slenderize", "slice",
    "slick", "slide", "slight", "slim", "slime", "sling", "slink", "slip",
    "slit", "slither", "slobber", "slog", "slop", "slope", "slosh", "slot",
    "slouch", "slough", "slow", "sludge", "slug", "sluice", "slum", "slumber",
    "slump", "slur", "slurp", "smack", "smart", "smash", "smatter", "smear",
    "smell", "smelt", "smile", "smirch", "smirk", "smite", "smoke", "smolder",
    "smooch", "smooth", "smother", "smudge", "smuggle", "snack", "snaffle", "snag",
    "snail", "snake", "snap", "snare", "snarf", "snarl", "snatch", "sneak",
    "sneer", "sneeze", "snicker", "sniff", "sniffle", "snigger", "snip", "snipe",
    "snitch", "snivel", "snooker", "snoop", "snooze", "snore", "snorkel", "snort",
    "snow", "snowball", "snowplow", "snub", "snuff", "snuffle", "snug", "snuggle",
    "soak", "soap", "soar", "sob", "sober", "socialize", "sock", "socket",
    "sod", "solder", "soldier", "sole", "solemnize", "solicit", "solidify", "soliloquize",
    "solo", "solve", "somersault", "soothe", "sop", "sorrow", "sort", "sough",
    "sound", "soundproof", "soup", "sour", "source", "souse", "sow", "space",
    "spade", "span", "spangle", "spank", "spar", "spare", "spark", "sparkle",
    "sparrow", "spatter", "spawn", "spay", "speak", "spear", "spearhead", "specialize",
    "specify", "speck", "speckle", "spectate", "speculate", "speed", "spell", "spellbind",
    "spend", "spew", "sphere", "spice", "spiel", "spike", "spill", "spin",
    "spindle", "spiral", "spirit", "spit", "spite", "splash", "splatter", "splay",
    "splice", "splint", "splinter", "split", "splotch", "splurge", "splutter", "spoil",
    "spoke", "sponge", "sponsor", "spoof", "spook", "spool", "spoon", "spoonfeed",
    "sport", "spot", "spotlight", "spout", "sprain", "sprawl", "spray", "spread",
    "spreadeagle", "spree", "sprig", "spring", "sprinkle", "sprint", "spritz", "sprout",
    "spruce", "spud", "spume", "spur", "spurn", "spurt", "sputter", "spy",
    "squabble", "squad", "squall", "squander", "square", "squash", "squat", "squawk",
    "squeak", "squeal", "squeeze", "squelch", "squint", "squirm", "squirt", "squish",
    "stab", "stabilize", "stable", "stack", "staff", "stage", "stagger", "stagnate",
    "stain", "stake", "stale", "stalemate", "stalk", "stall", "stammer", "stamp",
    "stampede", "stanch", "stand", "standardize", "staple", "star", "starch", "stare",
    "stargaze", "start", "startle", "starve", "stash", "state", "station", "staunch",
    "stave", "stay", "stead", "steady", "steal", "steam", "steamer", "steamroll",
    "steamroller", "steel", "steep", "steepen", "steer", "stem", "stencil", "step",
    "stereotype", "sterilize", "stew", "steward", "stick", "stickle", "stiff", "stiffen",
    "stifle", "stigmatize", "still", "stilt", "stimulate", "sting", "stink", "stint",
    "stipple", "stipulate", "stir", "stitch", "stock", "stockade", "stockpile", "stoke",
    "stomach", "stomp", "stone", "stonewall", "stoning", "stooge", "stool", "stoop",
    "stop", "stopgap", "stopper", "stopwatch", "store", "storm", "story", "stout",
    "stow", "straddle", "strafe", "straggle", "straighten", "strain", "straiten", "strand",
    "strangle", "strap", "stratify", "straw", "stray", "streak", "stream", "streamline",
    "strengthen", "stress", "stretch", "strew", "striate", "stricken", "stride", "strike",
    "string", "strip", "stripe", "strive", "stroke", "stroll", "strop", "structure",
    "struggle", "strum", "strut", "stub", "stucco", "stud", "study", "stuff",
    "stultify", "stumble", "stump", "stun", "stunt", "stupefy", "stutter", "style",
    "stylize", "stymie", "sub", "subcontract", "subdivide", "subdue", "subedit", "subject",
    "subjoin", "subjugate", "sublease", "sublet", "sublimate", "sublime", "submerge", "submerse",
    "submit", "subordinate", "suborn", "subpoena", "subscribe", "subserve", "subside", "subsidize",
    "subsist", "substantiate", "substitute", "subsume", "subtend", "subtitle", "subtract", "subvert",
    "succeed", "succor", "succumb", "suck", "suckle", "suction", "suds", "sue",
    "suffer", "suffice", "suffocate", "suffuse", "sugar", "sugarcoat", "suggest", "suit",
    "sulk", "sully", "sum", "summarize", "summer", "summit", "summon", "sun",
    "sunbathe", "sunburn", "sunder", "sup", "superimpose", "superintend", "supersede", "supervise",
    "supplant", "supple", "supplement", "supplicate", "supply", "support", "suppose", "suppress",
    "suppurate", "surcharge", "surf", "surface", "surge", "surmise", "surmount", "surname",
    "surpass", "surprise", "surrender", "surround", "survey", "survive", "suspect", "suspend",
    "sustain", "suture", "swab", "swaddle", "swag", "swagger", "swallow", "swamp",
    "swan", "swank", "swap", "swarm", "swash", "swat", "swathe", "sway",
    "swear", "sweat", "sweep", "sweeten", "swell", "swelter", "swerve", "swift",
    "swig", "swill", "swim", "swindle", "swing", "swipe", "swirl", "swish",
    "switch", "swivel", "swoon", "swoop", "swoosh", "syllabify", "symbolize", "sympathize",
    "symphonize", "synchronize", "syncopate", "syndicate", "synthesize", "syphon", "syringe", "systematize",
)

ENGLISH_NOUNS_ADJS: Tuple[str, ...] = (
    "abbey", "ability", "absence", "academy", "accent", "accident", "accord", "account",
    "accuracy", "acid", "acorn", "acre", "action", "activity", "actor", "actual",
    "acute", "adamant", "addition", "address", "adept", "adequate", "adherent", "adjacent",
    "admiral", "admission", "adobe", "adoption", "adorn", "adult", "advance", "advantage",
    "advent", "adventure", "adverse", "advice", "advisor", "aerial", "affair", "affection",
    "affinity", "affluent", "afraid", "afternoon", "agency", "agenda", "agent", "agile",
    "agony", "agreement", "agriculture", "ahead", "aid", "ailment", "aim", "air",
    "aircraft", "airline", "airport", "aisle", "ajar", "akin", "alabaster", "alarm",
    "album", "alchemy", "alcohol", "alcove", "alder", "alert", "algebra", "alias",
    "alibi", "alien", "alignment", "alike", "alive", "alkali", "allegory", "allergy",
    "alley", "alliance", "alligator", "allotment", "alloy", "allusion", "almanac", "almond",
    "alms", "aloe", "aloft", "alone", "aloof", "aloud", "alphabet", "alpine",
    "altar", "alternate", "altitude", "alto", "altruism", "aluminum", "alumnus", "amalgam",
    "amateur", "amaze", "amber", "ambient", "ambiguous", "ambition", "amble", "ambrosia",
    "ambulance", "ambush", "amenable", "amendment", "amenity", "amethyst", "amiable", "amicable",
    "amid", "amiss", "amity", "ammonia", "amnesia", "amnesty", "amoeba", "amoral",
    "amorous", "amorphous", "amount", "ampere", "amphibian", "ample", "amplifier", "amplitude",
    "ampule", "amulet", "amusement", "anachronism", "anagram", "analgesic", "analog", "analogy",
    "analysis", "analyst", "anarchy", "anatomy", "ancestor", "anchor", "anchovy", "ancient",
    "ancillary", "andante", "anecdote", "anemia", "anemone", "anesthesia", "anew", "angel",
    "anger", "angle", "angler", "angora", "angry", "angst", "anguish", "angular",
    "animal", "animate", "animosity", "animus", "anise", "ankle", "anklet", "annals",
    "annex", "annihilate", "anniversary", "annotation", "annual", "annuity", "annul", "anode",
    "anodyne", "anoint", "anomaly", "anon", "anonymous", "anorak", "answer", "ant",
    "antacid", "antagonist", "antarctic", "ante", "anteater", "antecedent", "antechamber", "antelope",
    "antenna", "anterior", "anteroom", "anthem", "anther", "anthology", "anthracite", "anthropology",
    "antic", "antibiotic", "antibody", "antidote", "antigen", "antimony", "antipathy", "antipode",
    "antiquary", "antique", "antiquity", "antiseptic", "antithesis", "antler", "antonym", "anvil",
    "anxiety", "anxious", "aorta", "apace", "apart", "apartment", "apathy", "ape",
    "aperitif", "aperture", "apex", "aphasia", "aphid", "aphorism", "apiary", "apiece",
    "aplomb", "apocalypse", "apocrypha", "apogee", "apologetic", "apology", "apoplexy", "apostasy",
    "apostle", "apostrophe", "apothecary", "appall", "apparatus", "apparel", "apparent", "apparition",
    "appeal", "appearance", "appease", "appellant", "appendage", "appendix", "appetite", "appetizer",
    "applause", "apple", "appliance", "applicable", "applicant", "application", "appliqu", "appointee",
    "appointment", "apportion", "apposite", "appraisal", "apprentice", "approach", "approbation", "appropriate",
    "approval", "approximate", "apricot", "april", "apron", "apropos", "apse", "apt",
    "aptitude", "aqua", "aqualung", "aquamarine", "aquarium", "aquatic", "aqueduct", "aqueous",
    "aquiline", "arabesque", "arable", "arachnid", "arbiter", "arbitrary", "arbitrate", "arbor",
    "arboreal", "arboretum", "arc", "arcade", "arcane", "arch", "archaeology", "archaic",
    "archangel", "archbishop", "archduke", "archer", "archery", "archetype", "archipelago", "architect",
    "architecture", "archive", "archway", "arctic", "ardent", "ardor", "arduous", "area",
    "arena", "argent", "argon", "argot", "arguable", "argument", "argyle", "aria",
    "arid", "aright", "aristocrat", "arithmetic", "ark", "arm", "armada", "armadillo",
    "armament", "armature", "armchair", "armful", "armhole", "armistice", "armless", "armlet",
    "armor", "armory", "armpit", "armrest", "army", "aroma", "aromatic", "around",
    "arousal", "arpeggio", "arraign", "arrangement", "arrant", "array", "arrear", "arrest",
    "arrival", "arrogant", "arrow", "arrowhead", "arrowroot", "arroyo", "arsenal", "arsenic",
    "arson", "art", "arterial", "artery", "artesian", "artful", "arthritis", "artichoke",
    "article", "articulate", "artifact", "artifice", "artificial", "artillery", "artisan", "artist",
    "artistic", "artistry", "artless", "artwork", "asbestos", "ascendancy", "ascendant", "ascension",
    "ascent", "ascertain", "ascetic", "ascorbic", "ascribe", "aseptic", "asexual", "ash",
    "ashamed", "ashen", "ashore", "ashtray", "aside", "asinine", "askance", "askew",
    "aslant", "asleep", "asocial", "asp", "asparagus", "aspect", "aspen", "asperity",
    "aspersion", "asphalt", "asphodel", "asphyxia", "aspic", "aspirant", "aspirate", "aspiration",
    "aspirin", "assail", "assailant", "assassin", "assault", "assay", "assemblage", "assembly",
    "assent", "assertion", "assertive", "assessment", "assessor", "asset", "assiduous", "assignment",
    "assimilate", "assistance", "assistant", "associate", "association", "assonance", "assorted", "assortment",
    "assuage", "assumption", "assurance", "assured", "aster", "asterisk", "astern", "asteroid",
    "asthma", "astigmatism", "astir", "astonish", "astound", "astrakhan", "astral", "astray",
    "astride", "astringent", "astrology", "astronaut", "astronomer", "astronomy", "astrophysics", "astute",
    "asunder", "asylum", "asymmetry", "asymptote", "atavism", "atelier", "atheism", "atheist",
    "athlete", "athletic", "athwart", "atlas", "atmosphere", "atoll", "atom", "atomic",
    "atomizer", "atonal", "atone", "atonement", "atop", "atrium", "atrocious", "atrocity",
    "atrophy", "attach", "attache", "attachment", "attack", "attain", "attainable", "attainment",
    "attaint", "attar", "attempt", "attendance", "attendant", "attention", "attentive", "attenuate",
    "attest", "attic", "attire", "attitude", "attorney", "attraction", "attractive", "attribute",
    "attribution", "attributive", "attrition", "attune", "atypical", "aubergine", "auburn", "auction",
    "auctioneer", "audacious", "audacity", "audible", "audience", "audio", "audiovisual", "audit",
    "audition", "auditor", "auditorium", "auditory", "auger", "aught", "augment", "augur",
    "augury", "august", "auk", "aunt", "aura", "aural", "aureole", "auricle",
    "auricular", "aurora", "auscultation", "auspice", "auspicious", "austere", "austerity", "austral",
    "authentic", "author", "authoritarian", "authoritative", "authority", "authorize", "authorship", "autism",
    "auto", "autobiography", "autocracy", "autocrat", "autograph", "automate", "automatic", "automation",
    "automaton", "automobile", "automotive", "autonomic", "autonomous", "autonomy", "autopilot", "autopsy",
    "autumn", "autumnal", "auxiliary", "avail", "available", "avalanche", "avant", "avarice",
    "avaricious", "avatar", "avaunt", "avenge", "avenue", "aver", "average", "averse",
    "aversion", "avert", "avian", "aviary", "aviation", "aviator", "avid", "avidity",
    "avocado", "avocation", "avoidable", "avoidance", "avoirdupois", "avouch", "avow", "avowal",
    "avuncular", "await", "awake", "awaken", "award", "aware", "awareness", "awash",
    "away", "awe", "awesome", "awful", "awhile", "awkward", "awl", "awning",
    "awoke", "awry", "ax", "axial", "axil", "axilla", "axiom", "axiomatic",
    "axis", "axle", "axolotl", "ay", "aye", "azalea", "azimuth", "azote",
    "azure", "babble", "babe", "babel", "baboon", "babushka", "baby", "babyhood",
    "babyish", "babysit", "baccalaureate", "baccarat", "bacchanal", "bacillus", "back", "backache",
    "backbite", "backbone", "backbreaking", "backdate", "backdrop", "backer", "backfield", "backfire",
    "backgammon", "background", "backhand", "backhanded", "backhoe", "backing", "backlash", "backless",
    "backlog", "backpack", "backpedal", "backrest", "backroom", "backseat", "backside", "backslash",
    "backslide", "backspace", "backspin", "backstage", "backstairs", "backstay", "backstitch", "backstop",
    "backstretch", "backstroke", "backtalk", "backtrack", "backup", "backward", "backwash", "backwater",
    "backwoods", "backyard", "bacon", "bacteria", "bacterial", "bacteriology", "bacterium", "bad",
    "badge", "badger", "badinage", "badlands", "badminton", "baffle", "bag", "bagatelle",
    "bagel", "baggage", "baggy", "bagpipe", "bah", "bail", "bailiff", "bailiwick",
    "bairn", "bait", "baize", "bake", "baker", "bakery", "baksheesh", "balaclava",
    "balalaika", "balance", "balcony", "bald", "balderdash", "baldpate", "baldric", "bale",
    "baleen", "baleful", "balk", "balky", "ball", "ballad", "balladeer", "ballast",
    "ballerina", "ballet", "ballistic", "balloon", "ballot", "ballpark", "ballplayer", "ballpoint",
    "ballroom", "ballyhoo", "balm", "balmy", "baloney", "balsa", "balsam", "baluster",
    "balustrade", "bamboo", "bamboozle", "ban", "banal", "banality", "banana", "band",
    "bandage", "bandanna", "bandbox", "bandeau", "bandicoot", "bandit", "banditry", "bandoleer",
    "bandsman", "bandstand", "bandwagon", "bandwidth", "bandy", "bane", "baneful", "bang",
    "bangle", "banish", "banishment", "banister", "banjo", "bank", "bankbook", "banker",
    "banking", "banknote", "bankroll", "bankrupt", "bankruptcy", "banner", "bannock", "banns",
    "banquet", "banshee", "bantam", "banter", "banyan", "baobab", "baptism", "baptist",
    "baptistery", "baptize", "bar", "barb", "barbarian", "barbaric", "barbarism", "barbarity",
    "barbarous", "barbecue", "barbed", "barbel", "barbell", "barber", "barberry", "barbican",
    "barbiturate", "barcarole", "bard", "bare", "bareback", "barefaced", "barefoot", "barehanded",
    "bareheaded", "barelegged", "barely", "bargain", "barge", "baritone", "barium", "bark",
    "barker", "barley", "barleycorn", "barmaid", "barman", "barm", "barn", "barnacle",
    "barnstorm", "barnyard", "barometer", "barometric", "baron", "baroness", "baronet", "baronial",
    "barony", "baroque", "barouche", "barque", "barrack", "barracuda", "barrage", "barratry",
    "barrel", "barren", "barrette", "barricade", "barrier", "barring", "barrister", "barroom",
    "barrow", "bartender", "barter", "basalt", "base", "baseball", "baseboard", "baseless",
    "baseline", "basement", "bash", "bashful", "basic", "basil", "basilica", "basilisk",
    "basin", "basis", "bask", "basket", "basketball", "basketry", "basque", "bass",
    "basset", "bassinet", "bassist", "basso", "bassoon", "basswood", "bast", "bastard",
    "baste", "bastinado", "bastion", "bat", "batch", "bate", "bath", "bathe",
    "bather", "bathhouse", "bathos", "bathrobe", "bathroom", "bathtub", "bathyal", "bathymetry",
    "bathyscaphe", "bathysphere", "batik", "batiste", "baton", "batsman", "battalion", "batten",
    "batter", "battery", "batting", "battle", "battlefield", "battleground", "battlement", "battleship",
    "batty", "bauble", "bauxite", "bawd", "bawdy", "bawl", "bay", "bayberry",
    "bayonet", "bayou", "bazaar", "bazooka", "beach", "beachcomber", "beachhead", "beacon",
    "bead", "beadle", "beady", "beagle", "beak", "beaker", "beam", "bean",
    "beanbag", "beanstalk", "bear", "bearable", "beard", "bearded", "bearer", "bearing",
    "bearish", "bearskin", "beast", "beastly", "beat", "beaten", "beater", "beatific",
    "beatify", "beating", "beatitude", "beatnik", "beau", "beauteous", "beautician", "beautiful",
    "beautify", "beauty", "beaver", "becalm", "because", "beck", "beckon", "become",
    "becoming", "bed", "bedaub", "bedazzle", "bedbug", "bedchamber", "bedclothes", "bedcover",
    "bedding", "bedeck", "bedevil", "bedfellow", "bedizen", "bedlam", "bedpan", "bedpost",
    "bedraggle", "bedridden", "bedrock", "bedroll", "bedroom", "bedside", "bedsore", "bedspread",
    "bedspring", "bedstead", "bedstraw", "bedtime", "bee", "beech", "beechnut", "beef",
    "beefcake", "beefeater", "beefsteak", "beefy", "beehive", "beekeeper", "beeline", "beep",
    "beeper", "beer", "beeswax", "beet", "beetle", "beetroot", "befall", "befit",
    "befog", "before", "beforehand", "befoul", "befriend", "befuddle", "beg", "beget",
    "beggar", "beggarly", "begin", "beginner", "beginning", "begone", "begonia", "begrudge",
    "beguile", "behalf", "behave", "behavior", "behavioral", "behead", "behemoth", "behest",
    "behind", "behindhand", "behold", "beholden", "beholder", "behoove", "beige", "being",
    "belabor", "belated", "belay", "belch", "beleaguer", "belfry", "belie", "belief",
    "believable", "believe", "believer", "belittle", "bell", "belladonna", "bellboy", "belle",
    "bellflower", "bellhop", "bellicose", "belligerent", "bellow", "bellows", "bellwether", "belly",
    "bellyache", "bellybutton", "bellyful", "belong", "belonging", "beloved", "below", "belt",
    "beltway", "beluga", "bemoan", "bemuse", "bench", "benchmark", "bend", "beneath",
    "benedictine", "benediction", "benefaction", "benefactor", "benefice", "beneficence", "beneficent", "beneficial",
    "beneficiary", "benefit", "benevolence", "benevolent", "benighted", "benign", "benignant", "benignity",
    "benison", "bent", "benthic", "benthos", "bentwood", "benumb", "benzene", "benzine",
    "benzoate", "benzoin", "bequeath", "bequest", "berate", "bereave", "bereavement", "bereft",
    "beret", "berg", "bergamot", "beriberi", "berry", "berserk", "berth", "beryl",
    "beryllium", "beseech", "beseem", "beset", "beside", "besides", "besiege", "besmirch",
    "besom", "besot", "bespangle", "bespatter", "bespeak", "bespoke", "bespread", "best",
    "bestial", "bestiality", "bestiary", "bestir", "bestow", "bestowal", "bestrew", "bestride",
    "bet", "beta", "betake", "betatron", "betel", "bethink", "betide", "betimes",
    "betoken", "betray", "betrayal", "betroth", "betrothal", "betrothed", "better", "betterment",
    "bettor", "between", "betwixt", "bevel", "beverage", "bevy", "bewail", "beware",
    "bewilder", "bewilderment", "bewitch", "beyond", "bezel", "bezique", "bhang", "bias",
    "biased", "bib", "bibcock", "bible", "biblical", "bibliography", "bibliophile", "bibulous",
    "bicarbonate", "bicentennial", "biceps", "bicker", "biconcave", "biconvex", "bicuspid", "bicycle",
    "bicyclist", "bid", "biddable", "bidder", "bidding", "bide", "bidet", "biennial",
    "bier", "biff", "bifocal", "bifurcate", "big", "bigamist", "bigamous", "bigamy",
    "bighead", "bighorn", "bight", "bigot", "bigoted", "bigotry", "bigwig", "bijou",
    "bike", "biker", "bikini", "bilabial", "bilateral", "bilberry", "bile", "bilge",
    "bilingual", "bilious", "bilk", "bill", "billboard", "billet", "billfold", "billiards",
    "billing", "billingsgate", "billion", "billionaire", "billow", "billowy", "billy", "bimetallic",
    "bimonthly", "bin", "binary", "binaural", "bind", "binder", "bindery", "binding",
    "bindweed", "binge", "bingo", "binnacle", "binocular", "binomial", "biochemical", "biochemistry",
    "biodegradable", "biodiversity", "biofeedback", "biographer", "biographical", "biography", "biological", "biologist",
    "biology", "biomass", "biome", "biomedical", "biometry", "bionic", "biophysics", "biopsy",
    "biorhythm", "biosphere", "biosynthesis", "biota", "biotechnology", "biotic", "biotin", "bipartisan",
    "bipartite", "biped", "biplane", "bipolar", "birch", "bird", "birdbath", "birdbrain",
    "birdcage", "birdcall", "birdhouse", "birdie", "birdlime", "birdseed", "birdwatcher", "biretta",
    "birth", "birthday", "birthmark", "birthplace", "birthrate", "birthright", "birthstone", "biscuit",
    "bisect", "bisector", "bisexual", "bishop", "bishopric", "bismuth", "bison", "bisque",
    "bistro", "bit", "bitch", "bite", "biting", "bitmap", "bitter", "bittern",
    "bitternut", "bitters", "bittersweet", "bitty", "bitumen", "bituminous", "bivalve", "bivouac",
    "biweekly", "bizarre", "blab", "blabber", "black", "blackball", "blackberry", "blackbird",
    "blackboard", "blackbody", "blackcap", "blackcock", "blacken", "blackface", "blackfish", "blackfly",
    "blackguard", "blackhead", "blackheart", "blackjack", "blackleg", "blacklist", "blackmail", "blackout",
    "blacksmith", "blackthorn", "blacktop", "bladder", "blade", "blain", "blamable", "blame",
    "blameless", "blameworthy", "blanch", "blancmange", "bland", "blandish", "blandishment", "blank",
    "blanket", "blare", "blarney", "blase", "blaspheme", "blasphemous", "blasphemy", "blast",
    "blastema", "blastoderm", "blastoff", "blastula", "blatant", "blather", "blaze", "blazer",
    "blazon", "blazonry", "bleach", "bleacher", "bleak", "blear", "bleary", "bleat",
    "bleed", "bleeder", "bleep", "blemish", "blench", "blend", "blender", "blenny",
    "bless", "blessed", "blessing", "blight", "blighter", "blimp", "blind", "blinder",
    "blindfold", "blindness", "blindside", "blink", "blinker", "blintz", "blip", "bliss",
    "blissful", "blister", "blithe", "blithesome", "blitz", "blitzkrieg", "blizzard", "bloat",
    "bloater", "blob", "bloc", "block", "blockade", "blockage", "blockbuster", "blockhead",
    "blockhouse", "bloke", "blond", "blonde", "blood", "bloodbath", "bloodcurdling", "bloodhound",
    "bloodless", "bloodletting", "bloodline", "bloodmobile", "bloodshed", "bloodshot", "bloodstain", "bloodstock",
    "bloodstone", "bloodstream", "bloodsucker", "bloodthirsty", "bloody", "bloom", "bloomer", "blooming",
    "blooper", "blossom", "blot", "blotch", "blotter", "blouse", "blouson", "blow",
    "blowback", "blower", "blowfish", "blowfly", "blowgun", "blowhard", "blowhole", "blowout",
    "blowpipe", "blowsy", "blowtorch", "blowup", "blowy", "blowzy", "blubber", "bludgeon",
    "blue", "bluebell", "blueberry", "bluebird", "bluebonnet", "bluebook", "bluebottle", "bluecoat",
    "bluefish", "bluegill", "bluegrass", "bluejacket", "bluejay", "bluenose", "blueprint", "blues",
    "bluestocking", "bluestone", "bluet", "bluff", "bluing", "bluish", "blunder", "blunderbuss",
    "blunt", "blur", "blurb", "blurry", "blurt", "blush", "bluster", "blustery",
    "boa", "boar", "board", "boarder", "boarding", "boardinghouse", "boardroom", "boardwalk",
    "boast", "boastful", "boat", "boater", "boathouse", "boating", "boatload", "boatman",
    "boatswain", "boatyard", "bob", "bobbin", "bobble", "bobby", "bobcat", "bobolink",
    "bobsled", "bobsleigh", "bobtail", "bobwhite", "bock", "bode", "bodega", "bodice",
    "bodied", "bodiless", "bodily", "boding", "bodkin", "body", "bodyguard", "bodywork",
    "bog", "bogey", "bogeyman", "boggle", "boggy", "bogie", "bogus", "bohemian",
    "boil", "boiler", "boilerplate", "boisterous", "bola", "bold", "boldface", "bole",
    "bolero", "boletus", "boll", "bollard", "bollworm", "bologna", "boloney", "bolshevik",
    "bolster", "bolt", "bolus", "bomb", "bombard", "bombardier", "bombardment", "bombast",
    "bombastic", "bomber", "bombshell", "bombsight", "bonanza", "bonbon", "bond", "bondage",
    "bonded", "bondholder", "bondman", "bondsman", "bone", "boned", "bonehead", "boneless",
    "bonemeal", "bonesetter", "bonfire", "bongo", "bonhomie", "boniface", "bonito", "bonk",
    "bonkers", "bonnet", "bonny", "bonsai", "bonus", "bony", "boo", "boob",
    "booby", "boodle", "boogie", "boohoo", "book", "bookbind", "bookbinder", "bookcase",
    "bookclub", "bookend", "bookie", "bookish", "bookkeeper", "booklet", "bookmaker", "bookmark",
    "bookmobile", "bookplate", "bookseller", "bookshelf", "bookshop", "bookstall", "bookstore", "bookworm",
    "boom", "boomer", "boomerang", "boon", "boondock", "boondoggle", "boor", "boorish",
    "boost", "booster", "boot", "bootblack", "bootee", "booth", "bootie", "bootjack",
    "bootlace", "bootleg", "bootlegger", "bootless", "bootlick", "bootstrap", "booty", "booze",
    "boozer", "boozy", "bop", "boracic", "borage", "borate", "borax", "bordeaux",
    "bordello", "border", "borderland", "borderline", "bore", "boreal", "boredom", "borehole",
    "borer", "boric", "boring", "born", "borne", "boron", "borough", "borrow",
    "borrower", "borscht", "borzoi", "bosh", "bosk", "bosky", "bosom", "boss",
    "bossy", "bosun", "botanical", "botanist", "botany", "botch", "both", "bother",
    "bothersome", "bottle", "bottleful", "bottleneck", "bottler", "bottom", "bottomland", "bottomless",
    "botulism", "boucle", "boudoir", "bouffant", "bougainvillea", "bough", "bought", "bouillabaisse",
    "bouillon", "boulder", "boulevard", "bounce", "bouncer", "bouncing", "bouncy", "bound",
    "boundary", "bounden", "bounder", "boundless", "bounteous", "bountiful", "bounty", "bouquet",
    "bourbon", "bourgeois", "bourgeoisie", "bourn", "bourne", "bourse", "bout", "boutique",
    "boutonniere", "bovine", "bow", "bowdlerize", "bowel", "bower", "bowerbird", "bowery",
    "bowhead", "bowie", "bowl", "bowlder", "bowleg", "bowler", "bowlful", "bowline",
    "bowling", "bowman", "bowsprit", "bowstring", "box", "boxcar", "boxer", "boxful",
    "boxing", "boxwood", "boy", "boycott", "boyfriend", "boyhood", "boyish", "boysenberry",
    "bra", "brace", "bracelet", "bracer", "brachial", "brachiopod", "bracing", "bracken",
    "bracket", "brackish", "bract", "brad", "brae", "brag", "braggadocio", "braggart",
    "braid", "braille", "brain", "brainchild", "brainless", "brainpower", "brainstorm", "brainwash",
    "brainwave", "brainy", "braise", "brake", "brakeman", "bramble", "bran", "branch",
    "brand", "brandish", "brandy", "brant", "brash", "brass", "brasserie", "brassiere",
    "brassy", "brat", "brattice", "bratwurst", "bravado", "brave", "bravery", "bravo",
    "bravura", "brawl", "brawn", "brawny", "bray", "braze", "brazen", "brazier",
    "brazil", "breach", "bread", "breadbasket", "breadboard", "breadbox", "breadcrumb", "breadfruit",
    "breadline", "breadth", "breadwinner", "break", "breakable", "breakage", "breakaway", "breakdown",
    "breaker", "breakfast", "breakneck", "breakout", "breakthrough", "breakup", "breakwater", "bream",
    "breast", "breastbone", "breastplate", "breaststroke", "breastwork", "breath", "breathe", "breather",
    "breathless", "breathtaking", "breathy", "breccia", "breech", "breeches", "breed", "breeder",
    "breeding", "breeze", "breezeway", "breezy", "brethren", "breve", "brevet", "breviary",
    "brevity", "brew", "brewer", "brewery", "brewing", "briar", "bribe", "bribery",
    "brick", "brickbat", "bricklayer", "brickwork", "brickyard", "bridal", "bride", "bridegroom",
    "bridesmaid", "bridge", "bridgehead", "bridgework", "bridle", "brie", "brief", "briefcase",
    "briefing", "briefs", "brier", "brig", "brigade", "brigadier", "brigand", "brigandage",
    "brigantine", "bright", "brighten", "brightness", "brill", "brilliance", "brilliant", "brilliantine",
    "brim", "brimful", "brimstone", "brinded", "brindle", "brine", "bring", "brink",
    "brinkmanship", "briny", "brioche", "briquette", "brisk", "brisket", "bristle", "bristly",
    "britches", "brittle", "broach", "broad", "broadcast", "broadcloth", "broaden", "broadleaf",
    "broadloom", "broadside", "broadsword", "brocade", "broccoli", "brochette", "brochure", "brogan",
    "brogue", "broil", "broiler", "broke", "broken", "brokenhearted", "broker", "brokerage",
    "brolly", "bromide", "bromidic", "bromine", "bronchial", "bronchiole", "bronchitis", "broncho",
    "bronchus", "bronco", "brontosaurus", "bronze", "brooch", "brood", "brooder", "broody",
    "brook", "brooklet", "brooklime", "broom", "broomcorn", "broomstick", "broth", "brothel",
    "brother", "brotherhood", "brotherly", "brougham", "brought", "brouhaha", "brow", "browbeat",
    "brown", "brownie", "brownish", "brownout", "brownstone", "browse", "browser", "brucellosis",
    "bruin", "bruise", "bruiser", "bruit", "brunch", "brunet", "brunette", "brunt",
    "brush", "brushfire", "brushoff", "brushwood", "brushwork", "brusk", "brusque", "brutal",
    "brutality", "brutalize", "brute", "brutish", "bryony", "bryophyte", "bubble", "bubbly",
    "bubo", "bubonic", "buccaneer", "buck", "buckaroo", "buckboard", "bucket", "bucketful",
    "buckeye", "buckle", "buckler", "buckram", "bucksaw", "buckshot", "buckskin", "bucktooth",
    "buckwheat", "bucolic", "bud", "buddha", "budding", "buddy", "budge", "budgerigar",
    "budget", "budgetary", "budgie", "buff", "buffalo", "buffer", "buffet", "buffoon",
    "buffoonery", "bug", "bugaboo", "bugbear", "bugger", "buggy", "bughouse", "bugle",
    "bugler", "bugloss", "build", "builder", "building", "buildup", "built", "bulb",
    "bulbous", "bulbul", "bulge", "bulgy", "bulimia", "bulk", "bulkhead", "bulky",
    "bull", "bullace", "bulldog", "bulldoze", "bulldozer", "bullet", "bulletin", "bulletproof",
    "bullfight", "bullfighter", "bullfinch", "bullfrog", "bullhead", "bullhorn", "bullion", "bullish",
    "bullock", "bullpen", "bullring", "bullrush", "bullseye", "bullshit", "bully", "bullyrag",
    "bulrush", "bulwark", "bum", "bumble", "bumblebee", "bumboat", "bummer", "bump",
    "bumper", "bumpkin", "bumptious", "bumpy", "bun", "bunch", "bunco", "bund",
    "bundle", "bung", "bungalow", "bunghole", "bungle", "bungler", "bunion", "bunk",
    "bunker", "bunkhouse", "bunkmate", "bunko", "bunkum", "bunny", "bunsen", "bunt",
    "bunting", "buoy", "buoyancy", "buoyant", "bur", "burble", "burden", "burdensome",
    "burdock", "bureau", "bureaucracy", "bureaucrat", "bureaucratic", "burette", "burg", "burgee",
    "burgeon", "burgess", "burgh", "burgher", "burglar", "burglarize", "burglary", "burgle",
    "burgomaster", "burgundy", "burial", "burin", "burl", "burlap", "burlesque", "burly",
    "burn", "burner", "burning", "burnish", "burnoose", "burnout", "burp", "burr",
    "burro", "burrow", "bursa", "bursar", "bursary", "bursitis", "burst", "burthen",
    "bury", "bus", "busboy", "busby", "bush", "bushed", "bushel", "bushing",
    "bushman", "bushmaster", "bushwhack", "bushy", "busily", "business", "businesslike", "businessman",
    "busk", "busker", "buskin", "busman", "buss", "bust", "bustard", "buster",
    "bustle", "busy", "busybody", "busywork", "but", "butane", "butch", "butcher",
    "butchery", "butler", "butlery", "butt", "butte", "butter", "butterball", "buttercup",
    "butterfat", "butterfingers", "butterfly", "butterine", "buttermilk", "butternut", "butterscotch", "buttery",
    "buttock", "button", "buttonhole", "buttonhook", "buttonwood", "buttress", "buxom", "buy",
    "buyer", "buyout", "buzz", "buzzard", "buzzer", "buzzsaw", "buzzword", "bye",
    "bygone", "bylaw", "byline", "bypass", "bypath", "byplay", "byproduct", "byroad",
    "bystander", "byte", "byway", "byword", "cab", "cabal", "cabala", "cabalism",
    "cabana", "cabaret", "cabbage", "cabbie", "cabby", "cabdriver", "caber", "cabin",
    "cabinet", "cabinetmaker", "cabinetwork", "cable", "cablegram", "cabman", "cabochon", "caboodle",
    "caboose", "cabotage", "cabriolet", "cacao", "cachalot", "cache", "cachepot", "cachet",
    "cachinnate", "cackle", "cacophony", "cactus", "cad", "cadaver", "cadaverous", "caddie",
    "caddis", "caddish", "caddy", "cadence", "cadenza", "cadet", "cadge", "cadger",
    "cadi", "cadmium", "cadre", "caduceus", "caeca", "caecum", "caesar", "caesarean",
    "caesium", "caesura", "cafe", "cafeteria", "caffeine", "caftan", "cage", "cagey",
    "cagy", "cahoots", "caiman", "cairn", "caisson", "caitiff", "cajole", "cajolery",
    "cake", "cakewalk", "calabash", "calaboose", "calamine", "calamitous", "calamity", "calamus",
    "calash", "calcaneus", "calcareous", "calciferol", "calcification", "calcify", "calcimine", "calcine",
    "calcite", "calcium", "calculable", "calculate", "calculating", "calculation", "calculator", "calculus",
    "caldera", "caldron", "calendar", "calender", "calends", "calendula", "calf", "calfskin",
    "caliber", "calibrate", "calibration", "calico", "calif", "caliper", "caliph", "caliphate",
    "calisthenics", "calk", "call", "calla", "callboy", "caller", "calligrapher", "calligraphy",
    "calling", "calliope", "calliper", "callisthenics", "callous", "callow", "callus", "calm",
    "calmative", "calomel", "caloric", "calorie", "calorific", "calorimeter", "calumet", "calumniate",
    "calumnious", "calumny", "calvary", "calve", "calves", "calvinism", "calypso", "calyx",
    "cam", "camaraderie", "camber", "cambium", "cambric", "camel", "camellia", "camelopard",
    "cameo", "camera", "cameraman", "camisole", "camomile", "camouflage", "camp", "campaign",
    "campaigner", "campanile", "campanology", "campanula", "camper", "campfire", "campground", "camphor",
    "camphorated", "camping", "campsite", "campus", "camshaft", "can", "canal", "canalize",
    "canape", "canard", "canary", "canasta", "cancan", "cancel", "cancellation", "cancer",
    "cancerous", "candelabra", "candelabrum", "candela", "candescent", "candid", "candidacy", "candidate",
    "candidature", "candied", "candle", "candlelight", "candlemas", "candlepower", "candlestick", "candlewick",
    "candor", "candy", "candytuft", "cane", "canebrake", "canine", "canister", "canker",
    "cankerous", "cankerworm", "canna", "cannabis", "canned", "cannelloni", "cannery", "cannibal",
    "cannibalism", "cannibalize", "cannikin", "cannon", "cannonade", "cannonball", "cannoneer", "cannot",
    "cannula", "canny", "canoe", "canoeist", "canon", "canonical", "canonicals", "canonize",
    "canopy", "cant", "cantabile", "cantaloupe", "cantankerous", "cantata", "canteen", "canter",
    "canticle", "cantilever", "cantina", "canto", "canton", "cantonment", "cantor", "canvas",
    "canvasback", "canvass", "canyon", "cap", "capability", "capable", "capacious", "capacitance",
    "capacitor", "capacity", "caparison", "cape", "capelin", "caper", "capercaillie", "capillary",
    "capital", "capitalism", "capitalist", "capitalistic", "capitalize", "capitation", "capitol", "capitulate",
    "capitulation", "capon", "capote", "capriccio", "caprice", "capricious", "capricorn", "capriole",
    "capsicum", "capsize", "capstan", "capstone", "capsular", "capsule", "captain", "captaincy",
    "caption", "captious", "captivate", "captive", "captivity", "captor", "capture", "capuchin",
    "capybara", "car", "carabiner", "carabiniere", "caracal", "caracara", "carack", "caracol",
    "carafe", "caramel", "caramelize", "carapace", "carat", "caravan", "caravansary", "caravel",
    "caraway", "carbide", "carbine", "carbineer", "carbohydrate", "carbolic", "carbon", "carbonaceous",
    "carbonate", "carbonic", "carboniferous", "carbonize", "carborundum", "carboy", "carbuncle", "carburetor",
    "carcass", "carcinogen", "carcinogenic", "carcinoma", "card", "cardamom", "cardboard", "carder",
    "cardiac", "cardigan", "cardinal", "cardinalate", "cardiogram", "cardiograph", "cardiology", "cardiovascular",
    "cardsharp", "care", "careen", "career", "careerist", "carefree", "careful", "careless",
    "caress", "caret", "caretaker", "careworn", "carfare", "cargo", "caribou", "caricature",
    "caricaturist", "caries", "carillon", "cariole", "carious", "carload", "carmelite", "carmine",
    "carnage", "carnal", "carnality", "carnation", "carnelian", "carnival", "carnivore", "carnivorous",
    "carny", "carob", "carol", "caroler", "carom", "carotene", "carotid", "carousal",
    "carouse", "carousel", "carp", "carpal", "carpel", "carpenter", "carpentry", "carpet",
    "carpetbag", "carpetbagger", "carpeting", "carping", "carpool", "carport", "carpus", "carrack",
    "carrel", "carriage", "carriageway", "carrier", "carrion", "carrot", "carroty", "carry",
    "carryall", "carrycot", "carryover", "carsick", "cart", "cartage", "carte", "cartel",
    "carter", "cartesian", "carthusian", "cartilage", "cartilaginous", "cartographer", "cartography", "carton",
    "cartoon", "cartoonist", "cartouche", "cartridge", "cartwheel", "carve", "carver", "carving",
    "caryatid", "casaba", "casbah", "cascade", "cascara", "case", "casebook", "caseharden",
    "casein", "caseload", "casement", "casework", "caseworker", "cash", "cashew", "cashier",
    "cashmere", "casing", "casino", "cask", "casket", "casque", "cassava", "casserole",
    "cassette", "cassia", "cassino", "cassock", "cassowary", "cast", "castanet", "castaway",
    "caste", "castellated", "caster", "castigate", "castigation", "casting", "castle", "castoff",
    "castor", "castrate", "casual", "casualty", "casuist", "casuistry", "cat", "catabolism",
    "cataclysm", "cataclysmic", "catacomb", "catafalque", "catalepsy", "cataleptic", "catalog", "catalogue",
    "catalpa", "catalysis", "catalyst", "catalytic", "catalyze", "catamaran", "catamount", "catapult",
    "cataract", "catarrh", "catastrophe", "catastrophic", "catatonic", "catbird", "catboat", "catcall",
    "catch", "catchall", "catcher", "catching", "catchment", "catchpenny", "catchphrase", "catchpole",
    "catchup", "catchword", "catchy", "catechism", "catechist", "catechize", "catechumen", "categorical",
    "categorize", "category", "catenary", "catenate", "cater", "catercorner", "caterer", "caterpillar",
    "caterwaul", "catfish", "catgut", "catharsis", "cathartic", "cathead", "cathedral", "catheter",
    "cathode", "catholic", "catholicism", "catholicity", "cation", "catkin", "catnap", "catnip",
    "catsup", "cattail", "cattle", "cattleman", "catty", "catwalk", "caucus", "caudal",
    "caudate", "caught", "caul", "cauldron", "cauliflower", "caulk", "causal", "causality",
    "causation", "causative", "cause", "causeless", "causeway", "caustic", "causticity", "cauterize",
    "cautery", "caution", "cautionary", "cautious", "cavalcade", "cavalier", "cavalry", "cavalryman",
    "cave", "caveat", "caveman", "cavern", "cavernous", "caviar", "cavil", "cavitation",
    "cavity", "cavort", "cavy", "caw", "cay", "cayenne", "cayman", "cayuse",
)

PROPER_NOUNS: Tuple[str, ...] = (
    "Sherlock Holmes", "Dr. John Watson", "Professor Moriarty", "Inspector Lestrade",
    "Mrs. Hudson", "Mycroft Holmes", "Irene Adler", "Baker Street",
    "Scotland Yard", "Whitechapel", "Westminster", "Kensington",
    "Baskerville Hall", "Charing Cross", "Paddington", "Greenwich",
    "Piccadilly", "Bloomsbury", "Fleet Street", "Hampstead",
    "London", "Edinburgh", "Oxford", "Cambridge", "Bristol", "York",
    "Thames", "Victoria Station", "Waterloo Bridge", "Aldgate",
    "Devonshire", "Sussex", "Surrey", "Kent", "Cornwall",
)

UNICODE_ACCENT_WORDS: Tuple[str, ...] = (
    "café", "naïve", "résumé", "façade", "éclair", "déjà", "fiancé",
    "cliché", "protégé", "soin", "soirée", "château", "attaché", "matinée",
    "über", "doppelgänger", "señor", "mañana", "piñata", "jalapeño", "Ångström",
)


def build_english_lexicon() -> Tuple[List[str], List[str]]:
    """Build a deterministic ~5,500-word authentic English lexicon + 65,536-slot Zipf pool."""
    seen = set()
    vocab: List[str] = []

    def add(w: str) -> None:
        if w and w not in seen:
            seen.add(w)
            vocab.append(w)

    for w in ENGLISH_CORE_HIGH:
        add(w)
    for w in ENGLISH_NOUNS_ADJS:
        add(w)
    for w in ENGLISH_VERBS:
        add(w)

    # Add natural regular English morphological inflections to reach ~5,500+ words
    for v in ENGLISH_VERBS[:650]:
        if v.endswith("e"):
            add(v + "d")
            add(v + "s")
            if len(v) > 3 and not v.endswith("ee"):
                add(v[:-1] + "ing")
        elif v.endswith("y") and len(v) > 2 and v[-2] not in "aeiou":
            add(v[:-1] + "ied")
            add(v[:-1] + "ies")
            add(v + "ing")
        else:
            add(v + "ed")
            add(v + "ing")
            add(v + ("es" if v.endswith(("s", "x", "z", "ch", "sh")) else "s"))

    for n in ENGLISH_NOUNS_ADJS[:750]:
        if len(n) >= 4:
            if n.endswith("y") and n[-2] not in "aeiou":
                add(n[:-1] + "ies")
            elif not n.endswith("s"):
                add(n + ("es" if n.endswith(("x", "z", "ch", "sh")) else "s"))
            if n.endswith(("ful", "ous", "ive", "ant", "ent", "ble")):
                add(n + "ly")
                add(n + "ness")

    # Build a 65,536-entry Zipf-weighted lookup pool (O(1) sampling via 16-bit index)
    # P(rank r) ~ 1 / (r + 2.7)^1.02 (Mandelbrot-Zipf law for English text)
    n_vocab = len(vocab)
    weights = [1.0 / ((r + 2.7) ** 1.02) for r in range(n_vocab)]
    total_w = sum(weights)
    pool_size = 65536
    pool: List[str] = []
    acc = 0.0
    for w, wt in zip(vocab, weights):
        count = max(1, int(round((wt / total_w) * pool_size)))
        if len(pool) + count > pool_size:
            count = pool_size - len(pool)
        if count > 0:
            pool.extend([w] * count)
        if len(pool) >= pool_size:
            break
    # Pad/trim exact power-of-two 65536
    rng = random.Random(DEFAULT_SEED ^ 0x1111)
    while len(pool) < pool_size:
        pool.append(vocab[rng.randrange(n_vocab)])
    if len(pool) > pool_size:
        pool = pool[:pool_size]
    rng.shuffle(pool)
    return vocab, pool


# ---------------------------------------------------------------------------
# Code-tree technical vocabulary
# ---------------------------------------------------------------------------

CODE_PREFIXES: Tuple[str, ...] = (
    "async", "atomic", "batch", "bloom", "buffered", "cached", "chunked", "compact",
    "concurrent", "config", "core", "crypto", "delta", "dense", "direct", "distributed",
    "dynamic", "edge", "encoded", "epoch", "fast", "federated", "filtered", "fixed",
    "framed", "fuzzy", "global", "graph", "hashed", "hybrid", "immutable", "indexed",
    "inline", "internal", "journal", "kernel", "lazy", "lexical", "linear", "local",
    "locked", "mapped", "memory", "merged", "metric", "modular", "multi", "native",
    "nested", "net", "packed", "paged", "parallel", "parsed", "partition", "persistent",
    "pinned", "pipelined", "pooled", "prefix", "priority", "proto", "queued", "radix",
    "range", "raw", "reactive", "remote", "replicated", "ring", "routed", "safe",
    "sampled", "scalar", "scanned", "scoped", "sealed", "search", "secure", "segmented",
    "serial", "sharded", "shared", "simd", "slab", "sliced", "smart", "snapshot",
    "sorted", "sparse", "staged", "static", "stream", "strided", "structured", "suffix",
    "synced", "tagged", "telemetry", "tiered", "timed", "tokenized", "traced", "transactional",
    "typed", "unified", "vector", "verified", "versioned", "virtual", "wal", "window",
    "worker", "zero",
)

CODE_NOUNS: Tuple[str, ...] = (
    "adapter", "aggregator", "allocator", "analyzer", "archive", "arena", "automaton", "backend",
    "balancer", "barrier", "bitmap", "block", "broker", "bucket", "buffer", "builder",
    "bus", "cache", "catalog", "channel", "checkpoint", "cipher", "circuit", "classifier",
    "client", "clock", "cluster", "codec", "collector", "compactor", "compiler", "compressor",
    "context", "controller", "coordinator", "counter", "cursor", "daemon", "decoder", "detector",
    "digest", "directory", "dispatcher", "driver", "emitter", "encoder", "engine", "entry",
    "evaluator", "executor", "exporter", "extractor", "factory", "fetcher", "filter", "finder",
    "flusher", "formatter", "frame", "gateway", "generator", "guard", "handler", "hasher",
    "header", "heap", "histogram", "hook", "index", "ingestor", "inspector", "iterator",
    "journal", "keyspace", "latch", "ledger", "lexer", "limiter", "linker", "listener",
    "loader", "lock", "logger", "lookup", "manifest", "mapper", "matcher", "matrix",
    "mediator", "merger", "metric", "middleware", "monitor", "mux", "node", "normalizer",
    "observer", "offset", "operator", "optimizer", "oracle", "packer", "pager", "parser",
    "partitioner", "pipeline", "planner", "policy", "pool", "prefetcher", "probe", "processor",
    "profiler", "provider", "proxy", "publisher", "queue", "reader", "rebalancer", "receiver",
    "recorder", "reducer", "registry", "relay", "replicator", "reporter", "resolver", "router",
    "runner", "sampler", "scanner", "scheduler", "schema", "scorer", "scratch", "segment",
    "selector", "sender", "sequencer", "serializer", "server", "session", "shard", "sink",
    "sketch", "slice", "snapshot", "sorter", "source", "span", "splitter", "spooler",
    "stage", "state", "store", "stream", "stride", "supervisor", "table", "tailer",
    "target", "task", "tenant", "thread", "throttler", "ticker", "timer", "tokenizer",
    "tracker", "transcoder", "transport", "tree", "trigger", "validator", "verifier", "visitor",
    "watcher", "window", "worker", "writer",
)

CODE_VERBS: Tuple[str, ...] = (
    "acquire", "advance", "aggregate", "allocate", "append", "apply", "assert", "assign",
    "attach", "audit", "balance", "batch", "begin", "bind", "bisect", "broadcast",
    "build", "calibrate", "cancel", "capture", "check", "checksum", "claim", "cleanup",
    "clear", "clone", "close", "coalesce", "collect", "commit", "compact", "compare",
    "compile", "compress", "compute", "concat", "configure", "connect", "consume", "convert",
    "copy", "count", "create", "decode", "decompress", "decrypt", "dedupe", "defer",
    "deinit", "delete", "deliver", "dequeue", "derive", "deserialize", "detach", "detect",
    "digest", "disable", "discard", "dispatch", "drain", "drop", "emit", "enable",
    "encode", "encrypt", "enqueue", "ensure", "enter", "estimate", "evaluate", "evict",
    "execute", "expand", "expire", "export", "extend", "extract", "fetch", "fill",
    "filter", "finalize", "find", "finish", "flush", "fold", "format", "forward",
    "free", "freeze", "gather", "generate", "grow", "guard", "handle", "hash",
    "heal", "import", "index", "infer", "ingest", "init", "inject", "insert",
    "inspect", "install", "intern", "invalidate", "invoke", "iterate", "join", "launch",
    "lease", "limit", "link", "listen", "load", "lock", "log", "lookup",
    "map", "mark", "match", "measure", "merge", "migrate", "monitor", "mount",
    "move", "next", "normalize", "notify", "open", "optimize", "pack", "pad",
    "parse", "partition", "pause", "peek", "persist", "pin", "pipe", "plan",
    "poll", "pop", "prefetch", "prepare", "probe", "process", "profile", "project",
    "promote", "prune", "publish", "pull", "purge", "push", "put", "query",
    "queue", "read", "rebalance", "rebuild", "receive", "reclaim", "record", "recover",
    "recycle", "reduce", "refresh", "register", "rehash", "reject", "release", "reload",
    "remove", "rename", "repair", "replay", "replicate", "report", "request", "reserve",
    "reset", "resize", "resolve", "resume", "retain", "retry", "reverse", "rewind",
    "rotate", "route", "run", "sample", "sanitize", "save", "scale", "scan",
    "scatter", "schedule", "score", "seal", "search", "seed", "seek", "select",
    "send", "serialize", "serve", "set", "shard", "shift", "shrink", "shutdown",
    "sign", "signal", "skip", "slice", "snapshot", "sort", "spawn", "split",
    "spool", "stage", "start", "stat", "step", "stop", "store", "stream",
    "strip", "submit", "subscribe", "swap", "sweep", "sync", "tag", "tail",
    "teardown", "throttle", "tick", "tokenize", "trace", "track", "transcode", "transfer",
    "transform", "trim", "truncate", "try_lock", "unbox", "unmap", "unpack", "unpin",
    "unregister", "unseal", "unwrap", "update", "upgrade", "upload", "validate", "verify",
    "visit", "wait", "wake", "walk", "watch", "wrap", "write", "yield",
)

# ---------------------------------------------------------------------------
# Multilingual GBK-clean vocabularies (100% lossless round-trip UTF-8 <-> GBK <-> UTF-16LE)
# ---------------------------------------------------------------------------

ZH_WORDS: Tuple[str, ...] = (
    "分布式", "检索", "引擎", "系统", "架构", "算法", "性能", "优化",
    "数据", "压缩", "解压", "流式", "处理", "内存", "缓存", "索引",
    "模式", "匹配", "正则", "表达式", "自动机", "状态", "转换", "前缀",
    "过滤", "矢量", "指令", "并行", "调度", "任务", "队列", "工作",
    "线程", "吞吐", "延迟", "统计", "基准", "测试", "验证", "安全",
    "边界", "编码", "解码", "字符", "文本", "文档", "目录", "遍历",
    "归档", "日志", "审计", "监控", "指标", "追踪", "网络", "协议",
    "请求", "响应", "服务", "节点", "集群", "副本", "分片", "路由",
    "均衡", "容错", "恢复", "快照", "持久化", "存储", "磁盘", "读取",
    "写入", "顺序", "随机", "访问", "映射", "窗口", "分段", "切片",
    "缓冲", "零拷贝", "分配", "回收", "资源", "预算", "限流", "熔断",
    "超时", "取消", "句柄", "接口", "模块", "组件", "依赖", "构建",
    "编译", "链接", "运行", "环境", "配置", "参数", "选项", "标记",
    "输出", "格式", "校验", "哈希", "摘要", "签名", "版本", "发布",
    "报告", "分析", "评估", "对比", "精度", "召回", "密度", "分布",
    "随机性", "信息熵", "字节", "偏移", "行号", "上下文", "替换", "提取",
    "多行", "单行", "大小写", "折叠", "词边界", "忽略", "规则", "过滤树",
    "符号", "路径", "穿越", "防护", "异常", "错误", "诊断", "修复",
    "仓库", "代码", "工程", "开发", "维护", "文档化", "标准化", "可复现",
    "实验室", "北京", "上海", "深圳", "杭州", "成都", "南京", "武汉",
    "清晨", "夜晚", "微风", "阳光", "街道", "桥梁", "江水", "群山",
    "图书", "笔记", "信件", "钟表", "线索", "证据", "推理", "真相",
    "观察", "记录", "实验", "模型", "矩阵", "向量", "特征", "权重",
    "计算", "加速", "硬件", "处理器", "核心", "周期", "分支", "预测",
    "流水线", "局部性", "对齐", "填充", "结构", "字段", "指针", "引用",
    "生命周期", "所有权", "并发", "同步", "互斥", "原子", "无锁", "通道",
    "事件", "回调", "异步", "协程", "框架", "生态", "工具链", "命令行",
    "终端", "脚本", "自动化", "持续", "集成", "回归", "覆盖率", "质量",
    "稳定性", "可靠性", "扩展性", "兼容性", "透明度", "一致性", "完整性", "确定性",
)

JA_WORDS: Tuple[str, ...] = (
    "高速", "検索", "エンジン", "テキスト", "解析", "処理", "並列", "分散",
    "システム", "設計", "実装", "最適化", "圧縮", "展開", "ストリーム", "メモリ",
    "キャッシュ", "インデックス", "パターン", "正規表現", "状態", "遷移", "文字", "符号",
    "変換", "検証", "監査", "ログ", "集計", "統計", "測定", "比較",
    "ベンチマーク", "品質", "安全", "境界", "ファイル", "ディレクトリ", "探索", "規則",
    "無視", "出力", "結果", "一致", "行数", "速度", "帯域", "効率",
    "遅延", "応答", "要求", "基盤", "構造", "モジュール", "関数", "変数",
    "配列", "バッファ", "領域", "確保", "解放", "制限", "予算", "制御",
    "東京", "大阪", "京都", "横浜", "札幌", "福岡", "名古屋", "神戸",
    "データ", "モデル", "アルゴリズム", "ベクトル", "演算", "命令", "並列化", "同期",
    "非同期", "通信", "経路", "保護", "異常", "検知", "復旧", "記録",
    "再現性", "確定", "乱数", "分布", "エントロピー", "比率", "精度", "信頼",
)

RU_WORDS: Tuple[str, ...] = (
    "поиск", "алгоритм", "система", "данные", "поток", "память", "индекс", "текст",
    "анализ", "скорость", "сжатие", "архив", "файл", "строка", "шаблон", "выражение",
    "проверка", "модуль", "буфер", "вектор", "параллельно", "результат", "ошибка", "защита",
    "журнал", "метрика", "оценка", "качество", "энтропия", "граница", "символ", "кодировка",
    "запрос", "ответ", "сервер", "клиент", "узел", "кластер", "хранилище", "диск",
    "чтение", "запись", "таблица", "фильтр", "префикс", "суффикс", "совпадение", "подсчет",
    "контекст", "замена", "размер", "смещение", "протокол", "маршрут", "баланс", "резерв",
    "Москва", "Петербург", "Казань", "Сибирь", "время", "секунда", "точность", "надежность",
)

EL_WORDS: Tuple[str, ...] = (
    "αλγοριθμος", "συστημα", "δεδομενα", "αναζητηση", "κειμενο", "μνημη", "δεικτης", "ροη",
    "ταχυτητα", "συμπιεση", "αρχειο", "γραμμη", "προτυπο", "ελεγχος", "μετρηση", "ποιοτητα",
    "εντροπια", "κωδικοποιηση", "ασφαλεια", "δικτυο", "κομβος", "υπηρεσια", "αποτελεσμα", "σφαλμα",
)

# Verify 100% GBK encodability for every multilingual token at import time
def _filter_gbk_clean(words: Sequence[str]) -> Tuple[str, ...]:
    out = []
    for w in words:
        try:
            b = w.encode("gbk")
            if b.decode("gbk") == w:
                out.append(w)
        except UnicodeError:
            pass
    return tuple(out)


ZH_GBK_WORDS: Tuple[str, ...] = _filter_gbk_clean(ZH_WORDS)
JA_GBK_WORDS: Tuple[str, ...] = _filter_gbk_clean(JA_WORDS)
RU_GBK_WORDS: Tuple[str, ...] = _filter_gbk_clean(RU_WORDS)
EL_GBK_WORDS: Tuple[str, ...] = _filter_gbk_clean(EL_WORDS)

# Full-Unicode (non-GBK) technical vocabularies for standalone UTF-8 multilingual corpora
KO_WORDS: Tuple[str, ...] = (
    "검색", "엔진", "텍스트", "분석", "처리", "병렬", "분산", "시스템",
    "설계", "구현", "최적화", "압축", "해제", "스트림", "메모리", "캐시",
    "인덱스", "패턴", "정규식", "자동기", "상태", "전이", "유니코드", "경계",
    "변환", "검증", "감사", "로그", "통계", "측정", "비교", "벤치마크",
    "품질", "보안", "파일", "디렉터리", "탐색", "규칙", "무시", "출력",
    "결과", "일치", "속도", "대역폭", "효율", "지연", "응답", "요청",
    "서울", "부산", "인천", "대구", "대전", "광주", "데이터", "알고리즘",
)

AR_WORDS: Tuple[str, ...] = (
    "بحث", "محرك", "نص", "تحليل", "معالجة", "توازي", "توزيع", "نظام",
    "تصميم", "تنفيذ", "تحسين", "ضغط", "فك", "تدفق", "ذاكرة", "فهرس",
    "نمط", "تعبير", "حالة", "حدود", "ترميز", "تحقق", "سجل", "إحصاء",
    "قياس", "مقارنة", "جودة", "أمان", "ملف", "دليل", "نتيجة", "سرعة",
)

EMOJI_TOKENS: Tuple[str, ...] = (
    "🔍", "🚀", "🧪", "⚙️", "🌍", "📊", "🔐", "⚡", "📦", "🧭", "🛡️", "🔥",
)

# ---------------------------------------------------------------------------
# Loghub / HTTP / Syslog vocabularies (strictly RFC-5737 / RFC-2606 safe)
# ---------------------------------------------------------------------------

LOG_SERVICES: Tuple[str, ...] = (
    "api-gateway", "auth-service", "billing-worker", "cache-proxy", "cdn-edge",
    "checkout-api", "config-daemon", "crawler-node", "db-router", "doc-indexer",
    "edge-ingress", "event-bus", "feature-store", "file-scanner", "geo-resolver",
    "graph-engine", "health-probe", "ingest-worker", "job-scheduler", "kms-signer",
    "log-collector", "mail-relay", "media-transcoder", "metrics-sink", "notify-hub",
    "order-manager", "policy-engine", "query-planner", "rate-limiter", "search-engine",
    "session-store", "shard-keeper", "stream-broker", "telemetry-agent", "tls-terminator",
    "token-issuer", "trace-collector", "upload-handler", "vault-proxy", "webhook-sender",
)

LOG_HOSTS: Tuple[str, ...] = (
    "prod-us-east-01.example.net", "prod-us-east-02.example.net", "prod-us-west-04.example.net",
    "prod-eu-central-01.example.net", "prod-eu-west-03.example.net", "prod-ap-south-02.example.net",
    "edge-fra-07.example.org", "edge-lhr-11.example.org", "edge-nrt-05.example.org",
    "edge-sjc-09.example.org", "edge-iad-14.example.org", "edge-sin-03.example.org",
    "worker-01.internal.example", "worker-02.internal.example", "worker-03.internal.example",
    "worker-04.internal.example", "storage-01.internal.example", "storage-02.internal.example",
)

LOG_ENDPOINTS: Tuple[str, ...] = (
    "/api/v2/search", "/api/v2/index/documents", "/api/v2/users/profile", "/api/v2/orders/list",
    "/api/v2/billing/invoices", "/api/v2/sessions/refresh", "/api/v2/webhooks/dispatch",
    "/api/v2/metrics/ingest", "/api/v2/files/archive", "/api/v2/policies/evaluate",
    "/api/v1/healthz", "/api/v1/readyz", "/api/v1/status", "/api/v1/tokens/verify",
    "/api/v1/catalog/items", "/api/v1/streams/tail", "/api/v1/exports/csv",
    "/static/assets/app.bundle.js", "/static/assets/vendor.css", "/static/docs/reference.html",
    "/graphql", "/oauth2/token", "/oauth2/introspect", "/internal/debug/pprof",
)

LOG_USER_AGENTS: Tuple[str, ...] = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "curl/8.10.1",
    "webgrep-client/0.10.1 (+https://example.org/bot)",
    "Go-http-client/2.0",
    "python-httpx/0.27.2",
    "EnvoyProxy/1.31.2",
)

LOG_LEVELS: Tuple[str, ...] = ("DEBUG", "INFO", "INFO", "INFO", "INFO", "WARN", "WARN", "ERROR", "FATAL")

HTTP_METHODS: Tuple[str, ...] = ("GET", "GET", "GET", "GET", "POST", "POST", "PUT", "DELETE", "PATCH", "HEAD")

HTTP_STATUSES: Tuple[int, ...] = (
    200, 200, 200, 200, 200, 200, 201, 204, 301, 304,
    400, 401, 403, 404, 404, 409, 422, 429, 500, 502, 503, 504,
)

RFC_IPV4_PREFIXES: Tuple[str, ...] = ("192.0.2.", "198.51.100.", "203.0.113.", "10.24.", "10.88.", "172.16.")


def make_ipv4(rng: random.Random) -> str:
    pfx = RFC_IPV4_PREFIXES[rng.randrange(len(RFC_IPV4_PREFIXES))]
    if pfx.count(".") == 3:
        return f"{pfx}{rng.randrange(1, 254)}"
    return f"{pfx}{rng.randrange(1, 254)}.{rng.randrange(1, 254)}"


def make_ipv6(rng: random.Random) -> str:
    return f"2001:db8:{rng.getrandbits(16):x}:{rng.getrandbits(16):x}::{rng.getrandbits(16):x}"


def make_uuid4(rng: random.Random) -> str:
    a = rng.getrandbits(32)
    b = rng.getrandbits(16)
    c = (rng.getrandbits(16) & 0x0FFF) | 0x4000
    d = (rng.getrandbits(16) & 0x3FFF) | 0x8000
    e = rng.getrandbits(48)
    return f"{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}"


# Precomputed pure-integer fixed-point lookup table (scaled by 16) for
# round(16 * exp(4.12 + 0.44 * z)) clamped to [14*16, 230*16] over
# z in [-4.0, +4.0] in steps of 0.125 (65 entries).
# Used with 12-term integer Irwin-Hall sampling so corpus generation uses
# zero floating-point / libm transcendental calls at runtime.
PROSE_LEN_EXP_LUT_X16: Tuple[int, ...] = (
    224, 224, 224, 224, 224, 224, 236, 249, 263, 278, 294, 310, 328,
    346, 366, 387, 409, 432, 456, 482, 509, 538, 568, 600, 634, 670,
    708, 748, 790, 835, 882, 932, 985, 1041, 1099, 1162, 1227, 1297,
    1370, 1447, 1529, 1616, 1707, 1804, 1906, 2013, 2127, 2248, 2375,
    2509, 2651, 2801, 2959, 3126, 3303, 3490, 3680, 3680, 3680, 3680,
    3680, 3680, 3680, 3680, 3680,
)


def lognormal_prose_len_pure(rng: random.Random, lo: int = 14, hi: int = 230) -> int:
    """Pure-integer, libm-free lognormal sampler (Irwin-Hall order 12 + fixed-point LUT).

    Produces bit-identical integers across all Python versions, OSes, and C math libraries.
    """
    # Sum of 12 uniform 8-bit integers in [0, 255]: mean = 1530, stddev ~= 256.0.
    getbits = rng.getrandbits
    s = (
        getbits(8) + getbits(8) + getbits(8) + getbits(8)
        + getbits(8) + getbits(8) + getbits(8) + getbits(8)
        + getbits(8) + getbits(8) + getbits(8) + getbits(8)
    )
    # Shift so z = -4.0 maps to 0 and z = +4.0 maps to 2048 (step 32 per LUT bin = 0.125 sigma).
    pos = s - 1530 + 1024
    if pos <= 0:
        val = PROSE_LEN_EXP_LUT_X16[0] >> 4
    elif pos >= 2048:
        val = PROSE_LEN_EXP_LUT_X16[64] >> 4
    else:
        idx = pos >> 5
        frac = pos & 31
        v0 = PROSE_LEN_EXP_LUT_X16[idx]
        v1 = PROSE_LEN_EXP_LUT_X16[idx + 1]
        interp_x16 = v0 + (((v1 - v0) * frac) >> 5)
        val = (interp_x16 + 8) >> 4
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def lognormal_int(rng: random.Random, mu: float, sigma: float, lo: int, hi: int) -> int:
    """Frozen legacy v1.0/v1.1 helper retained solely for bit-exact Tier 0 fixture backward compatibility."""
    val = int(math.exp(rng.gauss(mu, sigma)))
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val
