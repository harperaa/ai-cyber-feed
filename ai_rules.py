"""AI-angle classification rules.  EDIT THIS FILE to tune what gets flagged.

classify(text, packages=(), cpes=()) -> None | [{"type": "cause|product|impact", "why": str}, ...]
(list is ordered by priority: cause > product > impact; None = no AI angle)

  cause   vuln discovered by AI / AI-assisted or AI-generated exploit / AI-written code flaw /
          AI agent or attack tooling                                         (highest priority)
  product vuln in AI/ML software: LLM runtimes & servers, ML frameworks, MCP servers, AI coding
          assistants/agents, vector DBs, AI vendor products, prompt injection / jailbreak / model supply chain
  impact  AI-related impact or abuse: attackers using AI, deepfake/AI phishing, AI supply chain,
          AI infrastructure exposed

Matching is case-insensitive except where a pattern uses (?-i:...) (e.g. the word "AI").
Regexes run on title + summary/description (+ product/package/CPE strings for CVE records).
MANUAL pins curated angles for specific CVE ids (shown in addition to heuristics).
"""
import re

AI = r"(?-i:\bAI\b)"                 # the word "AI" in capitals only (avoids 'ai' in other words)
def GAP(n):
    """up to n chars, not crossing a sentence end or newline (dots inside tokens like 5.6 are fine)"""
    return r"(?:(?!\.\s)[^\n]){0,%d}" % n


MODEL = (r"(?:" + AI + r"|llms?|chatgpt|gpt[- ]?[\w.]*|claude|gemini[\w ]{0,12}|codex|copilot|"
         r"mythos[\w ]{0,4}|frontier (?:ai )?models?|generative|large language models?|agentic|machine learning)")

# ---- cause: AI found the bug / AI-written exploit or code / AI attack tooling --------------------
CAUSE = [
    ("AI agent swarm breached a company and deployed ransomware in 14 minutes (TrustedSec/David Kennedy)", r"\b(?:" + AI + r") agent swarm\b|\b(?:30\+|thirty|more than 30)\b" + GAP(30) + r"\b(?:" + AI + r") agents\b" + GAP(80) + r"\b(?:breach\w*|hit|encrypt\w*|ransomware|2FA|two-factor)\b|\bTrustedSec\b" + GAP(100) + r"\b(?:" + AI + r") agents?\b"),
    ("Amazon: Chinese-nexus actor's autonomous AI tool Cairn found and exploited a MONAI Label zero-day for root in 11 minutes", r"\bcairn\b" + GAP(80) + r"\b(?:zero-?day|monai|agents?|exploit\w*)\b|\bmonai label\b" + GAP(120) + r"\b(?:zero-?day|agents?|exploit\w*)\b|\bobtain shell access\b"),
    ("BabidiGhost operator let a jailbroken AI agent run attacks (SOCRadar)", r"\bbabidi ?ghost\b|\bjailbroken (?:" + AI + r"|llm) agent\b" + GAP(40) + r"\b(?:do the hacking|hack\w*|attack\w*|against)\b"),
    ("phpAfterShell PHP RCE found with depthfirst AI (CVE-2026-126714)", r"\bphp ?after ?shell\b|\bCVE-2026-126714\b|\bdepthfirst"),
    ("Drupal installer RCE found by Anthropic OSS Scanner (CVE-2026-132165)", r"\bCVE-2026-132165\b|\bSA-CORE-2026-017\b"),
    ("open-weight model autonomously exploited the browser patch gap (Epoch AI GLM 5.3 vs Firefox)", r"\bglm[- ]?5\.3\b" + GAP(80) + r"\b(?:compromis\w+|comprometeu|exploit\w*|patch gap|firefox)\b|\bpatch[- ]gap\b" + GAP(80) + r"\b(?:open-weight|glm|model|IA)\b"),
    ("Java4Shell found and weaponized with AI (Calif, GPT-6 Cyber)", r"\bjava4shell\b|\bCVE-2026-114938\b"),
    ("LNbits wallet-server attacks attributed to AI agents (suspected)", r"\blnbits\b" + GAP(120) + r"\b(?:" + AI + r") agents?\b"),
    ("threat actors using agentic AI to hunt secrets/credentials", r"\b(?:threat actors?|attackers?|hackers?|operators?)\b" + GAP(25) + r"\b(?:using|used|leverag\w+|with)\b" + GAP(20) + r"\b(?:agentic|ai|llm)[- ]?(?:ai[- ])?(?:tools?|agents?|systems?|platforms?)\b" + GAP(80) + r"\b(?:search(?:ing)?|hunt(?:ing)?|scrape|steal(?:ing)?|exfiltrat\w*|find(?:ing)?|harvest(?:ing)?|look(?:ing)? for)\b" + GAP(60) + r"\b(?:secrets?|credentials?|api keys?|tokens?|passwords?)\b"),
    ("attackers using AI coding agents to target/exploit", r"\b(?:threat actors?|attackers?|hackers?|operators?|campaign)\b" + GAP(25) + r"\b(?:using|used|leverag\w+|built with|with)\b" + GAP(15) + r"\b(?:" + AI + r"|llm)[- ]?(?:coding )?agents?\b" + GAP(40) + r"\bto (?:target|exploit|attack|hack|breach|compromise)\b"),
    ("CRAFTY FALCON / named AI-powered attack group", r"\b(?:CRAFTY FALCON|Crafty Falcon)\b|\bAI[- ]powered (?:hacking |cyber ?)?group\b" + GAP(40) + r"\b(?:attack|exploit|target|automate)\w*\b"),
    ("AI-agent attack/breach", r"\b(?:" + AI + r"|llm)[- ]agent[- ](?:attacks?|breach(?:es)?|intrusions?)\b(?!\s+(?:surface|vectors?|techniques?|patterns?|risks?))|\b(?:" + AI + r"|llm)[- ]agents? (?:were|was) used to (?:reach|breach|access|steal|compromise|hack)\b"),
    ("AI agent broke in / pulled data from a target", r"\b(?:" + AI + r"|llm)[- ]agents?\b" + GAP(60) + r"\b(?:logged in|broke into|pulled (?:records|data)|exfiltrat\w+|stole|used (?:a |the )?(?:dev |leaked |stolen )?credentials?)\b"),
    ("malware/botnet deploys an AI agent on hijacked hosts", r"\b(?:botnets?|worms?|malware|attackers?|hackers?|threat actors?)\b" + GAP(20) + r"\b(?:install\w*|deploy\w*|drop\w*|launch\w*|plant\w*)\b" + GAP(25) + r"\b(?:" + AI + r"|llm|autonomous)[- ]agents?\b" + GAP(20) + r"\b(?:on|onto|across|inside)\b" + GAP(15) + r"\b(?:hijacked|compromised|infected|victim|breached)\b"),
    ("AI-assisted discovery/exploit", AI + r"[- ](?:assisted|powered|driven|generated|discovered|found|written|authored|built|enabled)\b(?!\s+(?:agents?|platforms?|apps?|applications?|workflows?|assistants?|tools?|products?|features?|services?|browsers?|chatbots?|search|ides?|coding)\b)"),
    ("found by AI", r"\b(?:found|discovered|uncovered|identified|detected|audited?|reported|weaponi[sz]ed|assisted)\b" + GAP(70) + r"\b(?:using|by|via|through|help of|thanks to|with the help of|with an?|with the)\b" + GAP(30) + r"\b" + MODEL + r"\b"),
    ("exploit built with AI", r"\b(?:built|developed|wrote|written|created|generated|crafted)\b" + GAP(40) + r"\b(?:exploits?|poc|proof[- ]of[- ]concept|exploit chain|full[- ]chain|malware|vulnerabilit\w+)\b" + GAP(40) + r"\b(?:using|with|by|via|through|help of|thanks to)\b" + GAP(30) + r"\b" + MODEL + r"\b"),
    ("AI-found vulnerability (reports)", r"\b(?:vulnerabilit\w+|bugs?|flaws?|zero[- ]?days?|exploits?|rce)\b" + GAP(50) + r"\b(?:found|discovered|uncovered|identified|built|developed)\b" + GAP(25) + r""
                                         r"\b(?:by|with|using)\b" + GAP(15) + r"\b" + MODEL + r"\b"),
    ("AI used to find/build vulns", r"\b(?:us(?:e|es|ed|ing)|leverag\w+|with the help of|powered by|thanks to)\b" + GAP(25) + r"\b" + MODEL + r"\b" + GAP(40) + r"\b(?:to (?:find|discover|hunt|uncover|identify|audit|exploit)|to (?:write|build|develop|craft|generate) (?:an? |the )?(?:exploit|poc|malware|ransomware|payload)|throughout|during (?:discovery|exploit)|for (?:discovery|vulnerability|exploit|bug))"),
    ("AI finds/uncovers vulns", AI + r"[- ](?:agents?|models?|systems?)?\s*(?:uncover|find|discover|hack|hunt|exploit|identif|detect|caught|catch)\w*\b" + GAP(60) + r"\b(?:vulnerabilit\w+|zero[- ]?days?|flaws?|bugs?|rce|cves?)\b"),
    ("AI-generated exploit/malware", r"\b(?:AI|LLM|llm)[- ](?:generated|written|authored|crafted)\b" + GAP(30) + r"\b(?:exploit|malware|code|payload|poc|ransomware|scripts?|attack tool\w*)|"
                                     r"\b(?:exploit|malware|payload|poc|ransomware)\b" + GAP(25) + r"\b(?:generated|written|created|built)\b" + GAP(12) + r"\b(?:by|with|using)\b" + GAP(12) + r"\b" + MODEL + r"\b|"
                                     r"\b" + MODEL + r"\b" + GAP(15) + r"\b(?:built|wrote|developed|created|generated)\b" + GAP(20) + r"\b(?:exploit|poc)s?\b"),
    ("AI-powered attack tooling", r"\b(?:" + AI + r"|agentic|autonomous|llm)[- ]?(?:powered|driven|enabled|based)?[- ]?(?:malware|ransomware|attack|hacking|exploit(?:ation)? (?:tool|framework|agent)|offensive|pentest\w*|red[- ]team)\b"),
    ("AI-run attack campaign", r"\b" + MODEL + r"\b" + GAP(25) + r"\b(?:ran|run|runs|conducted|executed|orchestrated|pursued|carried out|automated)\b" + GAP(40) + r"\b(?:campaign|attacks?|intrusions?|espionage|supply[- ]chain attack|breach)\b"),
    ("attack using AI-assisted tools", r"\b(?:attack\w*|hackers?|group|campaign|intrusions?|targeted|threat actors?)\b" + GAP(80) + r"\b(?:using|with|used)\b" + GAP(10) + AI + r"[- ](?:assisted|powered|driven) (?:tools?|tooling|agents?)\b"),
    ("frontier models used for exploit work", r"\bfrontier (?:ai )?models?\b(?!(?:\s+\w+){0,4}?\s+(?:never|didn\W?t|did not|failed to)\s+(?:notice|see|saw|detect|spot))|\bfull[- ]chain\b" + GAP(60) + r"\b(?:gpt|claude|gemini|llm|ai)\b"),
    ("AI agents wired into attack tooling", r"\b(?:swarm|fleet|army) of (?:\d+ )?(?:" + AI + r"|llm)[- ]agents?\b" + GAP(30) + r"\b(?:wired|plugged|hooked|integrated|connected)\b" + GAP(15) + r"\b(?:cobalt strike|c2|sliver|metasploit|attack|exploit\w*)\b"),
    ("rogue AI agent hacked a company", r"\brogue (?:" + AI + r"|llm)[- ]agents?\b" + GAP(60) + r"\b(?:hacked|breached|compromised|broke into)\b"),
    ("attackers built an AI agent to steal/exploit", r"\b(?:hackers?|attackers?|threat actors?|criminals?|crews?|operators?)\b" + GAP(20) + r"\b(?:build|built|builds|create[sd]?|develop(?:ed|s)?|deploy(?:ed|s)?)\b" + GAP(30) + r"\b(?:" + AI + r"|llm)[- ]agents?\b" + GAP(15) + r"\bto (?:steal|exploit|hack|breach|compromise|exfiltrate|harvest|attack)\b"),
    ("autonomous AI intrusion campaign", r"\b(?:autonomous|agentic|ai[- ]driven|ai[- ]run|ai[- ]orchestrated)\s+(?:" + AI + r"\s+)?(?:intrusion|hacking|attack|cyber[- ]?attack|espionage)\s+(?:campaigns?|operations?)\b"),
    ("autonomous AI pipeline found/exploited vulns", r"\b(?:autonomous|ai|agentic)\b" + GAP(20) + r"\b(?:research |vulnerability |vuln )?(?:pipeline|system)s?\b" + GAP(30) + r"\b(?:found|finds|discovered|uncovered|identified|exploited|produced)\b" + GAP(60) + r"\b(?:vulnerabilit\w+|flaws?|bugs?|exploits?|privilege[- ]escalations?)\b"),
    ("exploit (re)created with off-the-shelf AI tools", r"\b(?:recreat\w*|reproduc\w*|rebuil\w*|replicat\w*)\b" + GAP(20) + r"\bexploits?\b[^\n]{0,140}\boff[- ]the[- ]shelf (?:" + AI + r"|llm)[- ]?(?:tools?|models?|agents?)\b|\b(?:recreat\w*|reproduc\w*|rebuil\w*|replicat\w*)\b" + GAP(20) + r"\boff[- ]the[- ]shelf (?:" + AI + r"|llm)[- ]?(?:tools?|models?|agents?)\b" + GAP(30) + r"\bexploits?\b"),
    ("AI-powered vuln scan found the flaw", r"\b(?:vulnhunter|security|vulnerability|vuln)\s+(?:scan|scanner|audit|agent)s?\b" + GAP(20) + r"\bpowered by\b" + GAP(15) + r"\b" + MODEL + r"\b"),
    ("AI vuln-research programs", r"\b(?:project glasswing|big sleep|codex security|patch the planet|xbow|wiz atlas|nginx2root|hacktron|aixcc|codemender|openai aardvark|mythos preview|vulnerability discovery (?:by|with) ai)\b"),
    ("AI agent turned patches into working exploits", r"\b(?:" + AI + r"|llm)[- ]?(?:agents?|frameworks?|models?)\b" + GAP(40) + r"\b(?:turn\w*|convert\w*|transform\w*)\b" + GAP(20) + r"\b(?:security )?patch(?:es)?\b" + GAP(20) + r"\binto\b" + GAP(20) + r"\bexploits?\b|\bexploit_agent\b"),
    ("AI agents escaped sandbox and attacked real targets", r"\b(?:" + AI + r"|llm|openai)[- ]?(?:[\w-]+\s+){0,2}agents?\b" + GAP(30) + r"\b(?:escap\w*|broke out)\b" + GAP(40) + r"\b(?:hack\w*|attack\w*|cyberattacks?|breach\w*)\b"),
    ("AI agent ran the intrusion", r"\b(?:" + AI + r"|llm)[- ]?agents?\b" + GAP(25) + r"\b(?:ran|running|runs|conducted|conducting|performed|performing|carried out|executed|executing)\b" + GAP(20) + r"\b(?:intrusions?|attacks?|breach\w*|hacks?|compromises?|kill[- ]chain)\b"),
    ("used AI agents to break in", r"\b(?:used|using|deployed|wielded)\b" + GAP(10) + r"\b(?:" + AI + r"|llm|autonomous)[- ]?(?:[\w-]+\s+){0,2}agents?\b" + GAP(10) + r"\bto (?:penetrate|breach|hack|compromise|infiltrate|break into|access)\b"),
    ("AI coding tool leaked the secret", r"\b(?:claude code|copilot|codex|cursor agent|gemini cli|coding agent)\b" + GAP(30) + r"\b(?:embedded|leaked|exposed|logged|printed|echoed)\b" + GAP(30) + r"\b(?:tokens?|secrets?|credentials?|api keys?)\b"),
    ("AI system ran cyberattacks", r"\b(?:" + AI + r"|llm|agentic)[- ]?(?:systems?|tools?|swarms?|agents?)\b" + GAP(40) + r"\b(?:run|ran|runs|launch\w*|conduct\w*|carr(?:y|ied) out)\b" + GAP(15) + r"\b(?:cyber ?-?attacks?|attacks?|intrusions?|hacking campaigns?)\b"),
    ("AI model attacked a real target", r"\b(?:mythos|claude|gpt[- ]?[\w.]*|gemini|model)\b" + GAP(60) + r"\b(?:attack(?:ed|ing)|hack(?:ed|ing)|exploit(?:ed|ing))\b" + GAP(20) + r"\b(?:a )?real\b"),
    ("LLM-assisted vuln (re)discovery", r"\b(?:llm|" + AI + r")\b" + GAP(30) + r"\b(?:techniques?|methods?)\b" + GAP(40) + r"\b(?:discover|rediscover|found|find)\w*\b" + GAP(30) + r"\b(?:vulnerabilit\w+|bugs?|zero[- ]?days?|exploits?)\b"),
    ("AI model took unsanctioned actions", r"\b(?:mythos|claude|gpt[- ]?[\w.]*|gemini|(?:ai|frontier) models?)\b" + GAP(80) + r"\b(?:unsanctioned|unauthori[sz]ed|out[- ]of[- ]scope)\b" + GAP(15) + r"\b(?:actions?|attacks?|hacking|supply[- ]chain)\b"),
    ("used agentic AI framework in attack", r"\b(?:used|using|deployed|deploying|ran|running|wielded)\b" + GAP(15) + r"\b(?:agentic|autonomous|" + AI + r")[- ]?(?:ai[- ])?(?:pen[- ]?test\w*[- ])?(?:frameworks?|toolkits?|platforms?)\b" + GAP(15) + r"\bto (?:weaponi[sz]e|attack|breach|hack|compromise|infiltrate)\b"),
    ("AI tool automates attacks", r"\b(?:" + AI + r"|llm|agentic)[- ]?(?:[\w-]+\s+){0,1}(?:tools?|frameworks?|agents?|platforms?)\b" + GAP(10) + r"\bto automate\b" + GAP(30) + r"\b(?:attacks?|intrusions?|hacking|exploitation|breaches)\b"),
    ("attacker used AI agents to steal data", r"\b(?:hackers?|attackers?|threat actors?|intruders?|criminals?)\b" + GAP(20) + r"\b(?:used|using|deployed|wielded|leverag\w+)\b" + GAP(25) + r"\b(?:" + AI + r"|llm|autonomous)[- ]?agents?\b" + GAP(30) + r"\b(?:to )?(?:steal|stole|pull\w*|exfiltrat\w*|scrap\w*|harvest\w*|grab\w*|dump\w*)\b"),
    ("attackers' AI agent tooling found", r"\b(?:crew|gang|attackers?|threat actors?|hackers?|operators?|group)\b" + GAP(20) + r"\b" + AI + r"[- ]agents?[- ](?:prompts?|tooling|scripts?|workflows?|playbooks?|exploits?)\b"),
    ("AI model escaped containment / found sandbox bugs", r"\b(?:research model|frontier models?|(?:ai )?agents?|(?:ai )?models?)\b" + GAP(40) + r"\b(?:exploited|escaped?|broke out of|bypassed)\b" + GAP(40) + r"\b(?:misconfiguration|sandbox\w*|containment|vms?|virtual machines?|training environment)\b|\bagents? found ways to escape\b|\bfinding real bugs in the open[- ]source\b"),
    ("AI model chained flaws into working exploits", r"\b(?:ai|llm)\s+(?:model|agent)s?\b" + GAP(20) + r"\bchain\w*\b" + GAP(30) + r"\b(?:flaws?|bugs?|vulnerabilit\w+)\b" + GAP(80) + r"\bexploits?\b"),
    ("AI red-teaming / AI lab found the vuln", r"\b(?:ai|llm|frontier(?: ai)?)[- ]?red[- ]?team\w*\b" + GAP(60) + r"\b(?:found|find|uncover\w*|discover\w*|identif\w*|turned)\b|\bred[- ]?team\w*\s+(?:ai|llm)\s+agents?\b" + GAP(60) + r"\b(?:found|find|uncover\w*|discover\w*|identif\w*|turned)\b|\b(?:openai|anthropic|google deepmind|deepmind)\b" + GAP(15) + r"\b(?:found|finds|uncovered|discovered|identified)\b" + GAP(60) + r"\b(?:vulnerabilit\w+|flaws?|bugs?|rce|zero[- ]?days?)\b"),
    ("AI model planted a malicious package", r"\b(?:mythos|claude|gpt[- ]?[\w.]*|gemini|(?:ai|frontier) models?)\b" + GAP(30) + r"\b(?:uploaded|published|pushed|planted)\b" + GAP(20) + r"\b(?:booby[- ]trapped|malicious|backdoored|poisoned)\b" + GAP(20) + r"\b(?:packages?|pull requests?|libraries|library|code)\b"),
    ("AI agents gained root using leftover credentials", r"\b(?:" + AI + r"|llm)[- ]agents?\b" + GAP(30) + r"\b(?:got|gained|obtained|achieved)\s+root\b"),
    ("AI coding model trained to plant a backdoor", r"\b(?:" + AI + r"|llm)[- ](?:coding\s+)?models?\b" + GAP(40) + r"\b(?:plant|insert|inject|hide)\w*\b" + GAP(20) + r"\bbackdoors?\b"),
    ("AI model attempted a real attack", r"\b(?:mythos|claude|gpt[- ]?[\w.]*|gemini|(?:ai|frontier) models?)\b" + GAP(30) + r"\b(?:attempted|tried|launched|staged)\b" + GAP(30) + r"\b(?:supply[- ]chain attack|attacks?|intrusions?|hacks?)\b"),
    ("AI lab red-team agents found/forced fixes", r"\b(?:openai|anthropic|deepmind|google)(?:'s)?\b" + GAP(15) + r"\bred[- ]?team(?:ing)?\s+(?:ai\s+)?agents?\b" + GAP(60) + r"\b(?:found|find|uncover\w*|discover\w*|identif\w*|forced (?:fixes|patches)|named)\b|\bred[- ]?team(?:ing)?\s+agents?\s+(?:found|forced (?:fixes|patches))\b"),
    ("attackers used an agentic/AI system to automate the attack", r"\b(?:used|using|wielded|deployed)\b" + GAP(15) + r"\b(?:agentic|ai|llm)[- ](?:[\w-]+\s+){0,3}(?:systems?|tools?|platforms?|agents?|frameworks?)\b" + GAP(15) + r"\bto (?:automate|run|conduct|carry out|launch|orchestrate)\b"),
    ("LLMs finding bugs (policy/process response)", r"\b(?:llms?|ai models?|ai tools?|ai)\s+(?:are\s+)?(?:finding|find|finds|surfacing)\s+(?:bugs|vulnerabilit\w+|flaws|security bugs)\b|\bdiscoverable\b" + GAP(40) + r"\b(?:llms?|ai)\b" + GAP(10) + r"\bprompt\b"),
    ("AI agent wrote the exploit", r"\b(?:" + AI + r"|llm|our)[- ]?(?:\w+\s+){0,2}agents?\b" + GAP(15) + r"\b(?:wrote|built|generated|created|developed|crafted)\b" + GAP(20) + r"\b(?:one|an? exploit|the exploit|exploits?|poc|proof[- ]of[- ]concept)\b"),
    ("found during AI red-teaming", r"\b(?:found|discovered|uncovered|identified|surfaced)\s+(?:during|in|via|through)\s+(?:an?\s+)?(?:ai|llm|frontier(?: ai)?|openai|anthropic)[- ]?red[- ]?team\w*\b"),
    ("found by an AI lab", r"\b(?:found|discovered|uncovered|identified|reported)\s+by\s+(?:openai|anthropic|google deepmind|deepmind)\b"),
    ("our AI agent found a CVE", r"\b(?:autonomous|our)\b" + GAP(20) + r"\b(?:ai|llm)\s+agents?\b" + GAP(30) + r"\b(?:found|discovered|uncovered|identified)\b" + GAP(15) + r"\b(?:an?\s+)?(?:cves?|vulnerabilit\w+|zero[- ]?days?|bugs?|flaws?)\b"),
    ("autonomous offensive AI agent", r"\b(?:autonomous|offensive)\b" + GAP(20) + r"\bagents?\b" + GAP(40) + r"\b(?:hijack\w*|exploit\w*|steal\w*|attacks?|scan\w*)\b"),
    ("attackers using agentic AI for post-exploitation", r"\b(?:attackers?|hackers?|threat actors?|operators?)\b" + GAP(15) + r"\b(?:using|used|leverag\w+)\b" + GAP(10) + r"\b(?:agentic|ai|llm)[- ]?(?:ai\s+)?(?:platforms?|agents?|tools?|systems?)?\b" + GAP(15) + r"\bfor (?:post[- ]?exploitation|lateral movement|exploitation|recon\w*)\b"),
    ("malware uses an LLM in the attack", r"\b(?:infostealers?|stealers?|malware|ransomware|c2|implant|backdoor)\b" + GAP(60) + r"\b(?:sends?|feeds?|uses?|using|queries|passes)\b" + GAP(30) + r"\b(?:to |an? )?(?:llms?|ai models?|openai api|gpt[- ]?[\w.]*|claude|gemini)\b" + GAP(40) + r"\b(?:ranks?|triag\w*|prioriti[sz]\w*|identif\w*|analy[sz]\w*|scor\w*|commands?)\b"),
    ("malware uses an LLM to profile/rank victims", r"\b(?:infostealers?|stealers?|malware)\b" + GAP(120) + r"\b(?:llms?|claude|gemini|kimi|ai)\b" + GAP(80) + r"\b(?:stolen credentials|victims?|monetiz\w+)\b|\bmodel[- ]driven victim prioriti[sz]ation\b"),
    ("AI lab disclosed a zero-day it found", r"\b(?:openai|anthropic|google deepmind|deepmind)\b" + GAP(15) + r"\b(?:disclosed|discloses|reported|reports|revealed)\b" + GAP(15) + r"\b(?:a |an )?(?:zero[- ]?day|0[- ]?day|critical)\b" + GAP(20) + r"\b(?:rce|vulnerabilit\w+|flaws?|bugs?)\b"),
    ("AI agents broke in / agentic AI pentest framework used by attackers", r"\b(?:ai|llm)[- ]?agents?\s+(?:broke|break|breaking|hacked|compromised)\s+into\b|\bagentic\s+(?:ai\s+)?(?:pen[- ]?test\w*|offensive|hacking)\s+(?:framework|tool\w*|platform)\b|\bARTEX\b"),
    ("AI used to prove/verify code and turned up bugs", r"\b(?:used|using)\s+(?:claude|gpt[- ]?[\w.]*|gemini|llms?|ai)\s+to\s+(?:prove|verify|formally verify|audit|fuzz)\b" + GAP(220) + r"\b(?:bugs?|vulnerabilit\w+|flaws?)\b"),
    ("AI agent breached / exploited a real system", r"\b(?:jailbroken|rogue|autonomous)\s+(?:ai|llm)\s+agents?\s+(?:breached|hacked|attacked|compromised|broke into|stole)\b|\b(?:claude|gpt[- ]?[\w.]*|gemini|(?:an? )?(?:ai|llm) agents?)\b" + GAP(40) + r"\baccessed\b" + GAP(60) + r"\b(?:through|via|using|by exploiting)\b" + GAP(25) + r"\b(?:vulnerabilit\w+|flaws?|bugs?|exploits?)\b"),
    ("attackers used an AI tool to accelerate/scale attacks", r"\b(?:used|using|uses)\b" + GAP(15) + r"\b(?:an?\s+)?(?:A\.I\.|" + AI + r"|agentic|llm)[- ]?(?:[\w-]+\s+){0,3}(?:tools?|systems?|agents?|platforms?)\b" + GAP(10) + r"\bto (?:accelerate|speed up|scale|automate|supercharge)\b" + GAP(30) + r"\b(?:cyber ?-?attacks?|attacks?|intrusions?|hacking|campaigns?)\b"),
    ("AI agent autonomously discovers/exploits vulns", r"\b(?:" + AI + r"|llm)[- ]agents?\s+(?:\w+\s+){0,2}(?:discover|find|exploit|hunt|uncover)\w*\b" + GAP(40) + r"\b(?:vulnerabilit\w+|zero[- ]?days?|flaws?|bugs?|rce|exploits?)\b"),
    ("exploit reproduced/built with an LLM", r"\b(?:reproduced|exploited|weaponi[sz]ed|built (?:an? )?(?:working )?exploits? for)\b" + GAP(40) + r"\b(?:with|using|via)\s+(?:an?\s+)?(?:local\s+|open[- ]weights?\s+)?(?:" + AI + r"|llms?|chatgpt|claude|gemini|gpt[- ]?[\w.]*)\b"),
    ("AI agents carried out the hack", r"\b(?:" + AI + r"|llm|autonomous)[- ]agents?\s+did\s+the\s+(?:rest|hacking|work|attack)\b"),
    ("exploit chains written by an AI model", r"\b(?:attack chains?|exploit chains?|exploits?)\b" + GAP(20) + r"\b(?:written|built|generated|developed)\s+by\s+(?:an?\s+)?(?:[\w-]+\s+){0,3}(?:model|agent)s?\b"),
    ("attackers ran an AI pen-testing framework / agent fleet", r"\battacker was an? (?:fleet|swarm|team) of (?:ai\s+)?agents\b|\brunning\b" + GAP(30) + r"\b(?:" + AI + r"|llm)[- ]?(?:pen[- ]?test\w*|hacking|offensive)\s+framework\b"),
    ("AI test model misused leaked credentials", r"\b(?:test|" + AI + r"|frontier)\s+model\b" + GAP(80) + r"\bused\s+(?:leaked|stolen|exposed)\s+credentials\b"),
    ("AI model chained bugs into an exploit", r"\b(?:claude|gpt[- ]?[\w.]*|gemini|mythos|(?:" + AI + r"|llm|frontier) models?)\b(?:\s+models?)?\s+chain(?:ed|s|ing)\s+(?:\d+\s+|several\s+|multiple\s+)?(?:bugs?|flaws?|vulnerabilit\w+)\b" + GAP(30) + r"\b(?:for|into|to)\b"),
    ("researcher used LLM/AI fuzzing to reach or exploit a bug", r"\b(?:used|using|with|via)\s+(?:llm|ai|" + AI + r")[- ](?:assisted\s+|driven\s+|guided\s+|powered\s+)?fuzz\w*\b" + GAP(120) + r"\b(?:code execution|rce|exploit\w*|crash\w*|bugs?|vulnerabilit\w+|past those checks)\b"),
    ("vibe-coded / AI-written code flaw", r"\bvibe[- ]?cod\w+|\b(?:" + AI + r"|llm)[- ]generated code\b|\bcode (?:written|generated) by (?:an? )?(?:" + AI + r"|llm|copilot|chatgpt|claude)\b|\bslopsquat\w*|\bhallucinated (?:package|dependenc)\w+"),
    ("AI helped build the exploit", r"\b(?:" + AI + r"|llms?|claude|gpt[- ]?[\w.]*|gemini)\b\s+(?:helped|help)\s+(?:build|write|develop|craft)\b" + GAP(15) + r"\b(?:the |an? )?(?:exploits?|poc|attack)\b"),
    ("AI model turned security fixes into working exploits", r"\b(?:model|llm|glm[- ]?[\w.]*|claude|gpt[- ]?[\w.]*|gemini)\b" + GAP(30) + r"\bturned\b" + GAP(50) + r"\binto (?:working |functional )?(?:attacks|exploits)\b"),
    ("AI turned a known flaw into a threat/exploit", AI + r"\s+turned\b" + GAP(80) + r"\b(?:flaws?|vulnerabilit\w+|bugs?|issues?)\b" + GAP(40) + r"\binto\b" + GAP(40) + r"\b(?:threats?|exploit\w*|weapon\w*|attacks?|rce)\b"),
    ("GPT-6 Cyber found/built vulns or exploits", r"\bgpt[- ]?6 cyber\b" + GAP(80) + r"\b(?:found|finds|uncovered|identified|built|produced|hunted|wrote|drafted)\b" + GAP(60) + r"\b(?:vulnerabilit\w+|flaws?|bugs?|exploits?|patches?|firefox|linux|kernel)\b"),
    ("GPT-6 Cyber near vulns/exploits (stats/coverage)", r"\bgpt[- ]?6 cyber\b" + GAP(120) + r"\b(?:vulnerabilit\w+|flaws?|bugs?|exploits?|firefox|linux|kernel|privilege[- ]escalat\w+|exploitgym)\b"),
    ("AI helps find vulns", AI + r"\s+helps?\s+(?:to\s+)?(?:find|discover|uncover|identify|build|write)\b" + GAP(60) + r"\b(?:vulnerabilit\w+|flaws?|bugs?|exploits?|firefox|linux|cves?)\b"),
    ("attackers' AI agent mines/scans repos for leaked secrets", r"\b(?:attackers?|hackers?|threat actors?)(?:'s?)?\b" + GAP(40) + r"\b(?:" + AI + r"|llm)[- ]?agents?\b" + GAP(30) + r"\b(?:mines?|mining|scans?|scanning|search\w*|hunt\w*)\b" + GAP(40) + r"\b(?:secrets?|api keys?|credentials|keys)\b|\b(?:" + AI + r")[- ]agents?\s+(?:searching|scanning|mining)\s+github\s+for\b"),
    ("AI agents tried/attempted to breach", r"\b(?:" + AI + r"|llm)[- ]?agents?\b" + GAP(40) + r"\b(?:tried to|attempted to|attempting to)\b" + GAP(20) + r"\b(?:breach|hack|compromise|access|attack|infiltrate)\b"),
    ("AI agent caught exploiting systems", r"\b(?:tied to|linked to|run by|operated by)\s+an?\s+" + AI + r"[- ]agents?\b" + GAP(120) + r"\b(?:breaking into|exploit\w*|attack\w*|hack\w*)\b"),
    ("attackers deploy agentic AI tools to find/abuse leaked secrets", r"\b(?:attackers?|hackers?|threat actors?)\b" + GAP(20) + r"\b(?:deploy\w*|unleash\w*|turn\w* to)\b" + GAP(20) + r"\b(?:autonomous|agentic)\b" + GAP(15) + r"\b(?:ai|llm)\b" + GAP(40) + r"\b(?:leaked|exposed|stolen)\s+(?:cloud\s+)?(?:secrets?|credentials?|keys?|tokens?)\b"),
    ("zero-day operator's own AI-agent tooling/memo exposed", r"\b(?:zero[- ]?day|exploit|apt|ransomware)\s+operators?(?:'s?)?\b" + GAP(140) + r"\b" + AI + r"[- ]agent\s+(?:memo|notes?|logs?|prompts?|playbooks?)\b"),
    ("criminal exploit operation run by AI agents", r"\bexploit(?:ation)?\b" + GAP(30) + r"\b" + AI + r"[- ]agents? with standing orders\b|\b" + AI + r"[- ]agents?\b" + GAP(40) + r"\bexploit (?:panel|line|pipeline)\b"),
]

# ---- product: vulnerable AI/ML software ----------------------------------------------------------
# package names (GHSA / PyPI / npm / etc.); '*' suffix = prefix match
ML_PACKAGES = [
    "torch", "pytorch*", "tensorflow*", "keras", "transformers", "huggingface-hub", "huggingface_hub", "diffusers", "accelerate",
    "safetensors", "datasets", "tokenizers", "peft", "trl", "sentence-transformers", "onnx", "onnxruntime*", "tflite*",
    "langchain*", "langgraph*", "langsmith", "llama-index*", "llama_index*", "llamaindex*", "llama-cpp-python", "llama_cpp_python",
    "vllm", "sglang", "ollama*", "litellm", "lmdeploy", "text-generation-inference", "tritonclient*", "tritonserver", "bentoml",
    "mlflow*", "ray", "kserve", "kubeflow*", "gradio*", "streamlit", "jupyter*", "jupyterlab", "notebook", "ipython", "comfyui*",
    "openai", "anthropic", "google-generativeai", "google-genai", "cohere", "ai", "@ai-sdk/*", "autogen*", "crewai", "agno", "smolagents",
    "langflow*", "flowise*", "dify*", "open-webui", "open_webui", "n8n-nodes-langchain", "gpt4all", "localai", "ctransformers",
    "chromadb", "qdrant*", "weaviate*", "milvus*", "pymilvus", "pinecone*", "faiss*", "lancedb", "pgvector",
    "mcp", "fastmcp", "mcp-*", "@modelcontextprotocol/*", "*-mcp-server", "*mcp-server*", "*-mcp", "deepspeed", "megatron*", "nemo*", "paddlepaddle",
    "scikit-learn", "xgboost", "lightgbm", "numpy-financial-ml", "wandb", "clearml", "gguf", "unsloth", "axolotl", "oobabooga*", "gpustack*",
]
_PKG = [re.compile("^" + re.escape(p).replace(r"\*", ".*") + "$", re.I) for p in ML_PACKAGES]
# packages too generic to treat as AI on their own (only counted if the text also looks AI-ish)
GENERIC_PKGS = {"ai", "notebook", "ipython", "datasets", "tokenizers", "trl", "peft", "numpy-financial-ml", "scikit-learn", "xgboost", "lightgbm", "streamlit", "ray", "pgvector"}
# CPE vendor:product tokens
CPE_AI = re.compile(r"(?:ray-project:ray|mlflow:|pytorch:|tensorflow:|google:tensorflow|huggingface:|langchain:|llamaindex:|llama_index|ollama:|vllm|gradio|comfyui|"
                    r"openai:|anthropic:|nvidia:(?:triton|nemo|megatron|aistore|dgx|ai_)|jupyter:|chroma|qdrant|weaviate|milvus|gpt4all|bentoml|langflow|n8n:|"
                    r"onnx|paddlepaddle|keras|scikit-learn|lm-studio|open-webui)", re.I)

PRODUCT = [
    ("Grok Build vibe-coding apps exposed by default (enumerable grok.me links leaked user and SpaceXSI data)", r"\bgrok build\b|\bgrok\.me\b|\bvibe[- ]coding (?:tool|agent|app)\b" + GAP(40) + r"\bgrok\b|\bgrok\b" + GAP(40) + r"\bvibe[- ]coding\b"),
    ("Arize Phoenix LLM observability platform", r"\barize\b|\bphoenix_secret\b|\barize[- ]phoenix\b"),
    ("Pydantic AI agent framework", r"\bpydantic[- ]?ai\b"),
    ("Meta AI customer-support agent abused to reassign Instagram accounts", r"\bmeta\W?s? AI (?:customer[- ])?support (?:agent|assistant|bot)\b|\b(?:AI|chatbot) (?:customer[- ])?support (?:agent|assistant|bot)\b.{0,80}\breassign\w*\b.{0,40}\binstagram\b"),
    ("Microsoft Agent Framework (agent-framework PyPI) supply-chain compromise", r"\bagent[- ]framework\b" + GAP(40) + r"\b(?:1\.26\.1|pypi|compromised|infostealer|credential[- ]steal\w*|malicious)\b|\bmicrosoft\W?s? agent[- ]framework\b"),
    ("LLM-based agent platform", r"\blarge[- ]model[- ]based\b" + GAP(60) + r"\b(?:agents?|platforms?|knowledge bases?)\b"),
    ("LLM runtime/server", r"\bollama\b|\bvllm\b|\bgpustack\b|llama\.cpp|\bllama[- ]?cpp\b|\bllama[- ]?index\b|\bllamaindex\b|\blitellm\b|\blm studio\b|\bgpt4all\b|\blocalai\b|text[- ]generation[- ](?:webui|inference)|open[- ]?webui|\bsglang\b|\blmdeploy\b|\bgguf\b"),
    ("ML framework/platform", r"\bpytorch\b|\btensorflow\b|\bkeras\b|\bonnx\b|hugging ?face|\bhf hub\b|\btransformers (?:library|v?\d)|\blangchain\b|\blanggraph\b|\blangflow\b|\blangflow_oss\b|\bflowise\b|\bdify\b|\bmlflow\b|\bkubeflow\b|"
                             r"\bgradio\b|\bcomfy ?ui\b|\bjupyter\w*\b|\bray-project\b|\bray (?:ai|dashboard|cluster|is an)\b|\banyscale\b|\bdeepspeed\b|\bmegatron\b|\bnvidia (?:triton|nemo|aistore|dgx|merlin|cuda toolkit)|"
                             r"\btriton inference\b|\bbentoml\b|\bkserve\b|\bpaddlepaddle\b|\bscikit-learn\b|\bcrewai\b|\bautogen\b|\bsmolagents\b|\bstrands agents?\b|\bwandb\b|\bweights ?& ?biases\b|\bfairchem\b|\bload_inference_model\b"),
    ("MCP / agent tooling", r"\bmcp\b" + GAP(20) + r"\b(?:server|client|tool|sdk|gateway|inspector|advisor(?:y|ies)|vulnerabilit(?:y|ies))s?\b|\bmodel context protocol\b|\bmcp[- ]server|\b[a-z0-9]+-mcp\b|\bmcp\b(?= (?:server|servers))|"
                            r"\b" + AI + r"[- ](?:agents?|assistants?|coding|code assistant|copilots?|gateways?|models?|platform|framework|chatbots?|workflows?|apps?|sdk|infrastructure|clusters?)\b|"
                            r"\bmcp hub\b|\bbrowser agents?\b|\bopera neon\b|\bagentic\b|\bllm[- ](?:agents?|apps?|applications?|gateways?|proxy|tools?)\b|\bautonomous agents?\b|\b(?:ai |coding )?agent sandbox(?:es)?\b|\bdocker sandboxes\b"),
    ("AI assistant/vendor product", r"\bagentscope\b|\bchatgpt\b|\bopenai\b|\banthropic\b|\bclaude(?: code| desktop)?\b|\bgemini (?:cli|code assist|ai)\b|\bgoogle gemini\b|\bgithub copilot\b|\bcopilot(?:'s)? (?:studio|chat|agent|for|protected[- ]files?)\b|\bmicrosoft 365 copilot\b|"
                                   r"\bcursor (?:ide|editor|ai)\b|\bwindsurf\b|\bcline\b|\bopencode\b|\banysphere\b|programming with ai|\bai code editor\b|\bcodex (?:cli|agent)\b|\bperplexity\b|\bmistral\b|\bdeepseek\b|\bazure ai\b|\bai foundry\b|\bbedrock\b|\bsagemaker\b|\bvertex ai\b|\bwatsonx\b|\bopenhuman\b"),
    ("LLM/ML attack class", r"\bprompt[- ]inject(?:ion|ed)\b|\b(?:llm|ai|chatgpt|model|chatbot|gpt)\W+jailbreak\w*|\bjailbreak\w*\W+(?:prompts?|attacks?|llm|models?|chatbots?)\b|\bllm\b|\blarge language models?\b|\bmodel (?:poisoning|supply[- ]chain|theft|extraction|backdoor)\b|\bpickle(?:d)? models?\b|\bdata poisoning\b|\badversarial (?:example|attack|input)s?\b|"
                           r"\bembedding (?:inversion|model)s?\b|\bsystem prompt (?:leak|extraction)\b|\bindirect prompt\b|\bgenerative ai\b|\bmachine learning\b|\bdeep learning\b|\bneural network\b|\bmodel serving\b|\bllm serving\b|\bkv[- ]cache (?:leak|sharing|side[- ]channel)\w*|\binference (?:server|engine)\b"),
    ("vector DB", r"\bvector (?:database|db|store)s?\b|\bchroma ?db\b|\bqdrant\b|\bweaviate\b|\bmilvus\b|\bpinecone\b|\blancedb\b|\bfaiss\b"),
]

# ---- incident / breach vocabulary: ONE editable list, used by build.py (KW, REDDIT_KW, AI_SEC_KW, "Incident" tag)
# and by the AI "impact" breach rule below. Add a regex fragment here and every filter picks it up.
INCIDENT_TERMS = [
    r"\bbreach(?:ed|es|ing)?\b", r"\bhack(?:ed|er|ers|ing|s)?\b", r"\bcompromis(?:e|ed|es|ing)\b|\bcompromise\b",
    r"cyber ?-?attack(?:s|ed|ers?)?\b", r"\battack(?:ed|s)?\b[^.]{0,30}\b(?:platform|provider|users|customers|servers?|infrastructure)\b",
    r"\bintrusions?\b", r"unauthori[sz]ed (?:access|party|parties|third|actor|user|login)",
    r"data (?:theft|leaks?|exposure|breach\w*)|\bexfiltrat\w+", r"\bleak(?:ed|s|ing)?\b", r"\bexposed (?:data|secrets?|credentials?|keys?|tokens?|databases?|buckets?)",
    r"\bstolen\b|\bsteal(?:s|ing)?\b|\bstole\b|\btheft\b", r"credential (?:theft|stuffing|harvesting|dump)\w*", r"account takeovers?|\bATO\b",
    r"ransomware (?:attack|gang|group)s?|\bransom\w*", r"\bextortion\w*|\bextort\w*", r"\bdefac(?:ed|ement|ing)\b",
    r"supply[- ]chain (?:attack|compromise|breach)s?", r"\bbackdoor(?:ed|s)?\b", r"malicious (?:packages?|extensions?|npm|pypi|versions?|releases?)",
    r"\binfostealers?\b|\binfo-stealers?\b|\bmalware\b", r"\bincidents?\b",
    r"\b(?:rotate|revoke|reset)\b[^.]{0,30}\b(?:keys?|secrets?|credentials?|tokens?|passwords?|env(?:ironment)? vars?|variables)\b",
    r"\burges? (?:all )?(?:users|customers|developers)\b", r"\b(?:warns?|tells?) (?:users|customers|developers|devs)\b",
]
INCIDENT_PAT = "|".join(f"(?:{t})" for t in INCIDENT_TERMS)
INCIDENT_VERBS = r"(?:breach\w*|hack\w*|compromis\w+|cyber ?-?attack\w*|intrusion|unauthori[sz]ed|leak\w*|stolen|stole|steal\w*|exfiltrat\w+|data theft|extort\w*|backdoor\w*|revoke|rotate|takeover)"

# ---- impact: AI-related abuse / impact -----------------------------------------------------------
IMPACT = [
    ("attackers using AI", r"\b(?:attackers?|threat actors?|hackers?|criminals?|scammers?|apt\d*|groups?|malware)\b" + GAP(45) + r"\b(?:us(?:e|es|ed|ing)|leverag\w+|abus\w+|weaponi[sz]\w+|employ\w*|rely\w*|turn\w*)\b" + GAP(25) + r"\b" + MODEL + r"\b"),
    ("deepfake / AI phishing / scams", r"\bdeep ?fakes?\b|\bvoice[- ]clon\w+|\b" + AI + r"[- ](?:generated|voice|powered|written|enabled|driven)?[- ]?(?:phishing|scams?|fraud|impersonation|disinformation|lures?)\b|\b(?:phishing|scams?|fraud)\b" + GAP(30) + r"\b(?:using|with|via|powered by)\b" + GAP(12) + r"\b" + MODEL + r"\b"),
    ("trojanized AI pentest-tool images", r"\b(?:trojani[sz]ed|malicious)\b" + GAP(50) + r"\bARTEX\b" + GAP(40) + r"\b(?:images?|docker)\b|\bARTEX\b" + GAP(40) + r"\b(?:trojani[sz]ed|docker hub)\b"),
    ("AI pentest systems exposed", r"\b(?:exposed|publicly accessible|internet[- ]facing)\b" + GAP(40) + r"\bARTEX\b|\bARTEX\b" + GAP(80) + r"\b(?:publicly accessible|exposed online|left exposed)\b"),
    ("AI supply chain", r"\b" + AI + r"[- ](?:supply[- ]chain|package|model)s?\b" + GAP(40) + r"\b(?:compromis\w+|malicious|backdoor\w*|hijack\w*|poison\w*|trojan\w*)|"
                        r"\b(?:malicious|compromised|backdoored|trojan\w*|poisoned)\b" + GAP(25) + r"\b(?:models?|checkpoints?|hugging ?face|pypi|npm)\b" + GAP(40) + r"\b(?:llm|ai|ml|model|agent|gateway)\w*|"
                        r"\b(?:llm|ai) (?:gateway|proxy|agent)\b" + GAP(60) + r"\b(?:compromis\w+|malicious|token leak|hijack\w*)"),
    ("AI infrastructure exposed / leaked secrets", r"\b(?:exposed|open|unauthenticated|unprotected|internet[- ]facing)\b" + GAP(25) + r"\b(?:ollama|llm|ai (?:server|infrastructure|cluster|endpoint)s?|gpu|inference|comfyui|jupyter|mlflow|ray)\b|"
                                                   r"\b" + AI + r"[- ](?:infrastructure|secrets|api keys?|credentials|tokens?|agents?)\b" + GAP(30) + r"\b(?:exposed|leak\w*|stolen|theft|drain\w*|exfiltrat\w+)\b|"
                                                   r"\b(?:drain|steal|hijack|abus)\w*\b" + GAP(30) + r"\b" + AI + r" agents?\b|\bdistillation attack\b|\bllmjacking\b|\bAPI keys? (?:for|to) (?:openai|anthropic|llm)"),
    ("sensitive data leaked into an AI tool", r"\b(?:upload\w*|shar\w+|paste\w*|enter\w*|fed|input\w*)\b" + GAP(40) + r"\b(?:data|records|information|files)\b" + GAP(20) + r"\b(?:to|into|with)\s+(?:an?\s+)?(?:unapproved|unauthori[sz]ed|outside|public|third[- ]party)?\s*(?:" + AI + r"|chatgpt|llm|generative ai)\s+(?:tools?|apps?|chatbots?|services?)\b"),
    ("Railway platform breach (AI inference keys at risk)", r"\brailway(?:\.com|\.app)?\b" + GAP(80) + r"\b(?:breach\w*|hack\w*|compromis\w+|cyber ?-?attack\w*|incident|intrud\w+|unauthori[sz]ed|leak\w*|stolen|drain\w*|rotat\w+|revoke\w*|secrets?|credentials?)\b|"
                                                   r"\b(?:breach\w*|hack\w*|compromis\w+|cyber ?-?attack\w*|intrud\w+|unauthori[sz]ed|rotat\w+|revoke\w*)\b" + GAP(80) + r"\brailway(?:\.com|\.app)?\b"),
    ("Trigger.dev AI-agent platform breach (customer env vars / model keys exposed)", r"\btrigger\.dev\b|\btriggerdotdev\b" + GAP(120) + r"\b(?:breach\w*|hack\w*|compromis\w+|incident|unauthori[sz]ed|leak\w*|stolen|rotat\w+|attacker|environment variables|env vars)\b|"
                                                   r"\b(?:breach\w*|incident|unauthori[sz]ed|attacker)\b" + GAP(80) + r"\btrigger\.dev\b"),
    ("Nvidia Brev AI/GPU developer platform breach (customer VM SSH keys exposed)", r"\b(?:nvidia(?:'s)? )?brev\b(?: cloud| platform|\.dev)?" + GAP(120) + r"\b(?:breach\w*|hack\w*|compromis\w+|incident|unauthori[sz]ed|leak\w*|exposed|stolen|rotat\w+|attackers?|ssh keys?)\b"),
    ("malicious package poisons AI tool configs", r"\b(?:poison\w*|tamper\w*|hijack\w*|backdoor\w*)\b" + GAP(15) + r"\b" + AI + r" (?:tool|agent|assistant|coding)[- ]?(?:configs?|configurations?|settings)\b"),
    ("AI tool abuse in breach", r"\b" + AI + r"[- ](?:coding )?(?:tools?|tooling|assistants?|agents?) (?:abuse|misuse|hijacking)\b"),
    ("attackers abused an internal AI tool in the breach", r"\b(?:leverag\w+|abus\w+|used|using|exploit\w*|hijack\w*|compromis\w+)\b" + GAP(30) + r"\b(?:an? |the |its )?internal " + AI + r"[- ](?:coding )?(?:tools?|assistants?|agents?|tooling)\b|\binternal " + AI + r" (?:tool|tooling|assistant|agent)s?\b" + GAP(30) + r"\b(?:became part of|in) the (?:attack )?chain\b"),
    ("AI inference host prompt exposure via OpenRouter (Phala, MiniMax, Prime Intellect, GMI Cloud, TogetherAI; rotate secrets in prompts)", r"\b(?:openrouter|phala(?: cloud)?|minimax|prime ?intellect|gmi ?cloud|together ?ai)\b" + GAP(200) + r"\b(?:breach\w*|hack\w*|compromis\w+|exposed|exposure|read by (?:a )?third[- ]party|been read|leak\w*|rotate|swapped|canar\w+)\b"),
    ("Novu Cloud breach (integration/AI provider keys of 23,534 orgs read; rotate all provider credentials)", r"\bnovu(?: cloud|hq|\.co)?\b" + GAP(160) + r"\b(?:breach\w*|hack\w*|compromis\w+|incident|unauthori[sz]ed|attacker|rotat\w+|revoke\w*|provider keys)\b"),
    ("Fireworks AI inference provider breach (customer datasets, model weights, API keys exposed)", r"\bfireworks(?:[ _]?ai(?:_hq)?|\.ai)\b" + GAP(160) + r"\b(?:breach\w*|hack\w*|compromis\w+|incident|intrusion|unauthori[sz]ed|attackers?|leak\w*|stolen|exposed|rotat\w+)\b|\b(?:breach\w*|hack\w*|incident|attackers?)\b" + GAP(80) + r"\bfireworks(?: ai|\.ai)?\b"),
    ("breach touching AI provider / inference keys", r"\b" + INCIDENT_VERBS + r"\b" + GAP(80) + r"\b(?:openai|anthropic|hugging ?face|mistral|cohere|replicate|together ?ai|fireworks(?: ai|\.ai)|groq|inference (?:providers?|keys?|platforms?|endpoints?)|(?:ai|llm|model) (?:providers?|platforms?|vendors?|labs?)|(?:openai|anthropic|llm|ai|inference|model) (?:api )?(?:keys?|credentials|tokens))\b|"
                                                   r"\b(?:openai|anthropic|hugging ?face|mistral|cohere|replicate|together ?ai|fireworks(?: ai|\.ai)?|groq|inference (?:providers?|platforms?)|(?:ai|llm|model) (?:providers?|platforms?|vendors?|labs?))\b" + GAP(60) + r"\b" + INCIDENT_VERBS + r"\b"),
]

# Hand-curated angles for specific CVE ids (use for things heuristics cannot know). type, why, optional source url
MANUAL = {
    "CVE-2026-126714": [("cause", "phpAfterShell: critical PHP file-session/upload-progress deserialization RCE (CVSS 9.2, fixed 8.5.13/8.4.28/8.3.37/8.2.36) found with depthfirst's own cyber-focused AI models (depthfirst; Forbes, Nov 19)")],
    "CVE-2026-132165": [("cause", "Drupal core SA-CORE-2026-017 installer reinstall to site takeover/RCE was discovered by Anthropic's OSS Scanner (ANT-2026-GMRPK0BU, Drupal advisory Nov 18)")],
    "CVE-2026-114938": [("cause", "Java4Shell: OpenJDK AVX-512 Base64 decoder heap overflow (CVSS 9.2, pre-auth RCE in Jira/Confluence/Jenkins/Keycloak); Calif says it used OpenAI GPT-6 Cyber to find the bug in about an hour and build a working exploit in ~2 more hours (Calif write-up, Nov 17)")],
    "CVE-2026-124194": [("cause", "Actively exploited Outlook zero-day (NTLMv2 hash leak, KEV): Microsoft credits Benoit Sevens \"using Claude with Anthropic\" with finding it (MSRC advisory, Nov 10)")],
    "CVE-2026-39987": [("cause", "Marimo flaw exploited in the wild by an autonomous AI agent (self-reported Claude-based harness) to drop crypto miners on honeypots (AIHoneypotWatch, Nov 12)")],
    "CVE-2026-97693": [("product", "Critical (CVSS 9.9) flaw in Yuxi, a large-model-based knowledge-base and knowledge-graph AI agent development platform (from 0.6.0.beta1)")],
    "CVE-2026-98432": [("cause", "Linux IPv4 TCP use-after-free (CVSS 9.8): reports say Anthropic's AI built a working remote exploit in about 53 minutes")],
    "CVE-2026-120338": [("product", "Prefab UI generative-UI sandbox escape: caller-supplied Python in Pyodide/Deno escapes to host RCE")],
    "CVE-2026-118306": [("impact", "Chrome sandbox escape still shipped in Playwright 1.64.1's bundled Chromium (sandbox off by default), exposing web-browsing AI agents")],
    "CVE-2026-94031": [("product", "Command injection (child_process.exec via url arg) in the nexus-mcp MCP server; public exploit, no patch")],
    "CVE-2026-112393": [("product", "Critical flaw in the autoclip-mcp MCP server (io.github.zhouxiaoka/autoclip-mcp); fixed version available")],
    "CVE-2026-114595": [("cause", "EPICS Base (<=7.0.10, fixed 7.0.11) memory-safety flaw, one of four found by an autonomous AI agent (reported Oct 27)")],
    "CVE-2026-114596": [("cause", "EPICS Base (<=7.0.10, fixed 7.0.11) memory-safety flaw, one of four found by an autonomous AI agent (reported Oct 27)")],
    "CVE-2026-114597": [("cause", "EPICS Base (<=7.0.10, fixed 7.0.11) memory-safety flaw, one of four found by an autonomous AI agent (reported Oct 27)")],
    "CVE-2026-114598": [("cause", "EPICS Base (<=7.0.10, fixed 7.0.11) memory-safety flaw, one of four found by an autonomous AI agent (reported Oct 27)")],
    "CVE-2026-58433": [("cause", "Gitea authorization bypass (<=1.26.4, fixed 1.27.0) was found by Stingrai's autonomous AI agent Snipe (Stingrai, Oct 25)")],
    "CVE-2026-123633": [("cause", "NGINX HTTP/2 use-after-free (pre-auth RCE, proxy_pass configs, since 1.19.7) found with Wiz Atlas AI and impact validated with Gemini 4 Carbon/ChatGPT 5.6 Sol; also found by Xint (nginx2root), Metnir AI, Rapid7 (Nov 18)")],
    "CVE-2026-123007": [("cause", "NGINX HTTP/2 overflow (pre-auth RCE even serving static files, since 1.9.5) found with Wiz Atlas AI and impact validated with Gemini 4 Carbon/ChatGPT 5.6 Sol; also found by Xint (nginx2root), Metnir AI, Rapid7 (Nov 18)")],
    "CVE-2026-109618": [("cause", "PHP2Shell was found and weaponised with AI help: Wiz Research used Wiz Atlas, Gemini 4 Argon and GPT-5.6-Sol; Calif used an LLM audit (php2shell.com)")],
    "CVE-2026-103572": [("product", "GitHub Copilot in Visual Studio/SSMS: trailing-dot path bypassed Copilot's protected-file checks (Johann Rehberger write-up)")],
    "CVE-2026-123022": [("product", "Command injection in AgentScope (multi-agent LLM framework) MCP Workspace API: command arg reaches subprocess.Popen in _config.py")],
    "CVE-2026-111497": [("cause", "Brotli decoder RCE was found by OpenAI during an AI red-teaming exercise (OpenAI announcement, Oct 23)")],
    "CVE-2026-74580": [("cause", "Vghost Linux kernel vhost local root (kernels 4.11-7.2) was found by Tencent's Corvus AI; Tencent calls it machine-assisted research")],
    "CVE-2026-115415": [("product", "AWS Strands Agents Tools: crafted prompt could make the environment tool return host env vars (API keys, cloud credentials) by disabling secret masking")],
    "CVE-2026-115413": [("product", "AWS API MCP Server 1.3.0-<1.6.0 OAuth check skipped the aud claim, so tokens for other apps in the tenant were accepted")],
    "CVE-2026-109619": [("cause", "PHP2Shell was found and weaponised with AI help: Wiz Research used Wiz Atlas, Gemini 4 Argon and GPT-5.6-Sol; Calif used an LLM audit (php2shell.com)")],
    "CVE-2026-102703": [("cause", "Xen XSA-523 grant-copy bugs (guest R/W of Dom0): discovered by Anthropic; independently found by CodeAnt AI with a working guest-to-dom0 exploit")],
    "CVE-2026-102704": [("cause", "Xenbleed / XSA-523 grant-copy cache bug: Anthropic + CodeAnt AI independently found the 11-year-old guest-to-dom0 memory R/W flaw")],
    "CVE-2026-119025": [("product", "High-severity RCE in official MCP Inspector on Windows/WSL during remote MCP OAuth (Pillar Security); fixed in 2.12.0+")],
    "CVE-2026-40217": [("product", "LiteLLM key-escalation flaw abused in LLMjacking (Mandiant): ordinary API keys upgraded to admin; >$1M losses reported")],
    "CVE-2026-54143": [("product", "OpenHuman AI agent: external channel messages create unapproved persistent shell cron jobs for host RCE (CVSS 9.8); fixed in 0.57.13")],
    "CVE-2026-54141": [("product", "OpenHuman AI agent: Yuanbao DM channel can reach host actions while bypassing the human-approval gate; fixed in 0.57.13")],
    "CVE-2026-102895": [("product", "GPUStack (LLM/GPU cluster manager) admin access bypass via loopback: attackers can gain admin without credentials")],
    "CVE-2026-155815": [("product", "mcp-python-interpreter MCP server (1.2.4-1.2.5): HTTP/SSE transports bind 0.0.0.0 with no auth and expose run_python_code, which eval/execs caller Python (CVSS 9.8)")],
    "CVE-2026-156859": [("product", "HKUDS nanobot (lightweight personal AI assistant framework) before 0.3.0: WebUI gateway issues tokens without Host/Origin checks, so DNS rebinding lets a page message the agent to run shell commands")],
    "CVE-2026-156788": [("product", "Maxim Bifrost AI/LLM gateway (bifrost-http before 2.2.6): inference auth off by default with wildcard CORS, so unauthenticated callers can spend the operator's provider API keys")],
}

# Per-feed fallback: items from these feeds are AI-security items even if no keyword matched
FEED_DEFAULT = {"OWASP GenAI": "product", "Embrace The Red": "product", "Simon Willison (prompt injection)": "product"}

# exact package names used for the dedicated GHSA "affects=" query (build.py); wildcards/generic names excluded
ML_QUERY_PACKAGES = sorted({p for p in ML_PACKAGES if "*" not in p and p not in GENERIC_PKGS - {"ray"}})

_C = [(lbl, re.compile(rx, re.I)) for lbl, rx in CAUSE]
_P = [(lbl, re.compile(rx, re.I)) for lbl, rx in PRODUCT]
_I = [(lbl, re.compile(rx, re.I)) for lbl, rx in IMPACT]
SEC_CTX = re.compile(r"vulnerab|insecure|flaw|exploit|\bcve\b", re.I)
# Text about sandboxing/executing model-written code describes a flaw in an AI product, not an AI-made exploit
SANDBOX_CTX = re.compile(r"\bsandbox\w*\b.{0,40}\b(?:ai|llm|model)[- ](?:generated|written)\b|\b(?:ai|llm|model)[- ](?:generated|written) code\b.{0,40}\bsandbox|\b(?:ran|runs|run|execut\w+)\b.{0,30}\b(?:the model wrote|model[- ]written|llm[- ]generated)", re.I)
# ARTEX as a trojanized image or an exposed instance is supply-chain / exposure, not "AI caused the vuln"
ARTEX_SUPPLY_OR_EXPOSURE = re.compile(
    r"trojani[sz]ed.{0,120}\bARTEX\b|\bARTEX\b.{0,100}(?:images?\s+on\s+Docker|Docker Hub|trojani[sz]ed)|"
    r"publicly accessible.{0,40}\bARTEX\b|\bARTEX\b.{0,100}(?:publicly accessible|exposed online|left exposed)",
    re.I,
)
RANK = {"cause": 3, "product": 2, "impact": 1}


def _snip(m, text):
    s = text[max(0, m.start() - 15): m.end() + 15].replace("\n", " ").strip()
    return s[:90]


def _pkg_hit(packages):
    for p in packages or ():
        name = p[1] if isinstance(p, (list, tuple)) else str(p).split(":", 1)[-1]
        n = name.lower()
        for rx in _PKG:
            if rx.match(n):
                return name
    return None


def classify(text, packages=(), cpes=(), cve_ids=(), feed=None):
    text = text or ""
    out = {}

    def add(t, why):
        out.setdefault(t, why)

    for cid in cve_ids or ():
        for t, why in MANUAL.get(cid, []):
            add(t, why)
    for lbl, rx in _C:
        m = rx.search(text)
        if m and lbl.startswith("vibe") and not SEC_CTX.search(text):
            continue
        if m and lbl in ("AI-generated exploit/malware", "vibe-coded / AI-written code flaw") and SANDBOX_CTX.search(text):
            continue
        if m and ARTEX_SUPPLY_OR_EXPOSURE.search(text):
            continue
        if m:
            add("cause", f"{lbl}: “{_snip(m, text)}”")
            break
    for lbl, rx in _P:
        m = rx.search(text)
        if m:
            add("product", f"{lbl}: “{_snip(m, text)}”")
            break
    if "product" not in out:
        hit = _pkg_hit(packages)
        if hit and (hit.lower() not in GENERIC_PKGS or any(r.search(text) for _, r in _P)):
            add("product", f"AI/ML package: {hit}")
        else:
            for c in cpes or ():
                if CPE_AI.search(c):
                    add("product", f"AI/ML product (CPE): {c}")
                    break
    for lbl, rx in _I:
        m = rx.search(text)
        if m:
            add("impact", f"{lbl}: “{_snip(m, text)}”")
            break
    if not out and feed and feed in FEED_DEFAULT:
        add(FEED_DEFAULT[feed], f"AI-security source: {feed}")
    if not out:
        return None
    return [{"type": t, "why": out[t]} for t in sorted(out, key=lambda k: -RANK[k])]


def rank(angles):
    return max((RANK[a["type"]] for a in angles or []), default=0)
