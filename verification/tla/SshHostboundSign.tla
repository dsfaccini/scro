------------------------- MODULE SshHostboundSign -------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Fault

\* The proxy process signs an SSH login only for the server that proved its
\* host key, after a passkey assertion over that login's own nonce (from a
\* phone passkey whenever phone-only enforcement applies), or under a live,
\* unexpired, same-generation grant such an assertion made. The gate process
\* is the adversary here: it may answer any login with any assertion the
\* person ever made, in any order.
\*
\* Two machines, two servers, three logins, and one lock, one block, or one
\* target delete+re-enroll at revision 1. Each property speaks of one
\* assertion at a time, so the person makes one. A grant covers two logins,
\* the approved one included. A behavior follows either the logins or machine
\* a's open connection: they share only the lock and the block.
Callers == {"a", "b"}
Hosts == {"H1", "H2"}
MaxLogins == 3
GrantUses == 2
LeaseTicks == 2

VARIABLES
    follows,       \* "logins" or "connection"
    unlocked, blocked, lockEpoch, blockEpoch, locks, blocks,
    targetGen, targetMut, \* generation of target H1 (moves on delete + re-enroll at rev 1)
    phoneRequired, \* TRUE when ios_required, or ios_if_paired with a paired iPhone
    forwardDenied, \* the person or the policy lets no forwarded login through
    issued,        \* nonces handed out: one per login
    logins,        \* logins the proxy process holds or is about to sign
    proofs,        \* assertions the person made (phone or browser passkey)
    grants,        \* grants the proxy process verified
    signed,        \* signatures that left the proxy process
    lease, overdue, \* machine a's open connection through scro ssh dial
    cut            \* a lock or a block closed that connection

vars == <<follows, unlocked, blocked, lockEpoch, blockEpoch, locks, blocks,
          targetGen, targetMut, phoneRequired, forwardDenied,
          issued, logins, proofs, grants, signed, lease, overdue, cut>>
authority == <<follows, unlocked, blocked, lockEpoch, blockEpoch, locks, blocks, targetGen, targetMut>>
lifeline == <<lease, overdue, cut>>

Epoch(c) == lockEpoch + blockEpoch[c]
MayAct(c) == unlocked /\ c \notin blocked
HostGen(h) == IF h = "H1" THEN targetGen ELSE 1

Init ==
    /\ follows \in {"logins", "connection"}
    /\ unlocked = TRUE /\ blocked = {}
    /\ lockEpoch = 0 /\ blockEpoch = [c \in Callers |-> 0]
    /\ locks = 0 /\ blocks = 0
    /\ targetGen = 1 /\ targetMut = 0
    /\ phoneRequired \in IF follows = "logins" THEN BOOLEAN ELSE {TRUE}
    /\ forwardDenied \in IF follows = "logins" /\ phoneRequired THEN BOOLEAN ELSE {FALSE}
    /\ issued = 0 /\ logins = {} /\ proofs = {} /\ grants = {} /\ signed = {}
    /\ lease = 0 /\ overdue = 0 /\ cut = FALSE

\* A client asks for a signature that names the server `named`. The session it
\* shows was bound by `proven`, or by no server.
Start(c, named, proven, forwarded) ==
    /\ follows = "logins" /\ issued < IF phoneRequired THEN MaxLogins ELSE 1
    /\ MayAct(c)
    /\ proven = named \/ Fault = "skipBind"
    /\ c = "b" => named = "H1" /\ ~forwarded \* machine b is there to be left alone
    /\ ~phoneRequired => c = "a" /\ named = "H1" /\ ~forwarded
    /\ issued' = issued + 1
    /\ logins' = logins \cup {[nonce |-> issued + 1, caller |-> c, host |-> named, proven |-> proven,
                               forwarded |-> forwarded, epoch |-> Epoch(c), tgen |-> HostGen(named),
                               grantTgen |-> 0, late |-> FALSE, grantExpired |-> FALSE, fromLateGrant |-> FALSE,
                               state |-> "held", basis |-> 0]}
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, proofs, grants, signed, lifeline>>

\* The person approves what the page shows, with either a phone passkey or a
\* browser passkey. A corrupt gate process may show any login beside any nonce.
Tap(nonce, c, host, forwarded, makesGrant, byPhone) ==
    /\ proofs = {}
    /\ nonce \in 1..issued
    /\ (~byPhone) => (nonce = 1 /\ c = "a" /\ host = "H1" /\ ~forwarded /\ ~makesGrant)
    /\ forwarded => ~forwardDenied /\ ~makesGrant
    /\ proofs' = proofs \cup {[nonce |-> nonce, caller |-> c, host |-> host,
                               forwarded |-> forwarded, grant |-> makesGrant, phone |-> byPhone]}
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, logins, grants, signed, lifeline>>

Proves(p, l) ==
    /\ p.nonce = l.nonce \/ Fault = "anyNonce"
    /\ p.caller = l.caller
    /\ p.host = l.host \/ Fault = "anyTarget"
    /\ p.forwarded = l.forwarded \/ Fault = "ignoreForward"
    /\ (phoneRequired => p.phone) \/ Fault = "allowBrowserWhenPhoneRequired"

\* The gate process answered. Taking l out of the held logins spends its nonce,
\* and a lock, block, or target mutation no longer finds it there.
Answer(l) ==
    /\ l \in logins /\ l.state = "held"
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.state = "answered"]}
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, proofs, grants, signed, lifeline>>

\* The answer allows l with assertion p.
AllowByProof(l, p) ==
    /\ l \in logins /\ l.state = "answered"
    /\ Proves(p, l)
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.state = "checked", !.basis = p.nonce, !.grantTgen = l.tgen]}
    /\ grants' = IF p.grant /\ (l.epoch = Epoch(l.caller) \/ Fault = "grantAfterBlock")
                    /\ (l.tgen = HostGen(l.host) \/ Fault = "resurrectGrant")
                    /\ (~l.late \/ Fault = "grantAfterDeadline")
                    /\ \A g \in grants : g.basis # p.nonce
                 THEN grants \cup {[basis |-> p.nonce, caller |-> p.caller, host |-> p.host,
                                    tgen |-> l.tgen, left |-> GrantUses - 1, expired |-> FALSE,
                                    fromLate |-> l.late]}
                 ELSE grants
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, proofs, signed, lifeline>>

\* The answer allows l under a grant id.
AllowByGrant(l, g) ==
    /\ l \in logins /\ l.state = "answered"
    /\ g \in grants /\ g.left > 0
    /\ ~g.expired \/ Fault = "grantTimerOnly"
    /\ ~l.forwarded
    /\ g.caller = l.caller /\ g.host = l.host
    /\ g.tgen = l.tgen \/ Fault = "resurrectGrant"
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.state = "checked", !.basis = g.basis,
                                                !.grantTgen = g.tgen, !.grantExpired = g.expired,
                                                !.fromLateGrant = g.fromLate]}
    /\ grants' = IF Fault = "endlessGrant" THEN grants
                 ELSE IF g.left = 1 THEN grants \ {g}
                 ELSE (grants \ {g}) \cup {[g EXCEPT !.left = @ - 1]}
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, proofs, signed, lifeline>>

\* The answer allows l and shows nothing.
AllowBare(l) ==
    /\ Fault = "trustGate"
    /\ l \in logins /\ l.state = "answered"
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.state = "checked"]}
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, proofs, grants, signed, lifeline>>

\* The last check before the signature leaves.
Release(l) ==
    /\ l \in logins /\ l.state = "checked"
    /\ logins' = logins \ {l}
    /\ LET ok == /\ MayAct(l.caller) \/ Fault = "skipRecheck"
                 /\ l.epoch = Epoch(l.caller) \/ Fault \in {"skipRecheck", "skipEpoch"}
                 /\ l.tgen = HostGen(l.host) \/ Fault \in {"skipRecheck", "resurrectGrant"}
                 /\ ~l.late \/ Fault = "timerOnly"
       IN signed' = IF ok THEN signed \cup {[nonce |-> l.nonce, caller |-> l.caller, host |-> l.host, proven |-> l.proven,
                                            forwarded |-> l.forwarded, basis |-> l.basis,
                                            grantTgen |-> l.grantTgen, signedGen |-> HostGen(l.host),
                                            late |-> l.late, grantExpired |-> l.grantExpired,
                                            fromLateGrant |-> l.fromLateGrant,
                                            authorized |-> MayAct(l.caller) /\ l.epoch = Epoch(l.caller),
                                            besideBlock |-> blocked \ {l.caller} # {}]}
                          ELSE signed
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, proofs, grants, lifeline>>

\* The hold's deadline passes while the machine sleeps, so no timer fired.
SleepPastDeadline(l) ==
    /\ l \in logins /\ l.nonce = 1 /\ ~l.late \* one login is enough
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.late = TRUE]}
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, proofs, grants, signed, lifeline>>

\* Wall-clock grant expiry passes while the machine sleeps, with no timer firing.
SleepPastGrantExpiry(g) ==
    /\ ~forwardDenied /\ g \in grants /\ g.left > 0 /\ ~g.expired
    /\ grants' = (grants \ {g}) \cup {[g EXCEPT !.expired = TRUE]}
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, logins, proofs, signed, lifeline>>

\* Target H1 is deleted and identically re-enrolled at revision 1 (new creation generation).
TargetDeleteReAdd ==
    /\ follows = "logins" /\ phoneRequired /\ ~forwardDenied /\ issued > 0 /\ locks + blocks + targetMut = 0
    /\ targetMut' = 1 /\ targetGen' = targetGen + 1
    /\ logins' = IF Fault = "resurrectGrant" THEN logins
                 ELSE {l \in logins : l.host # "H1" \/ l.state # "held"}
    /\ grants' = IF Fault = "resurrectGrant" THEN grants
                 ELSE {g \in grants : g.host # "H1"}
    /\ UNCHANGED <<follows, unlocked, blocked, lockEpoch, blockEpoch, locks, blocks,
                   phoneRequired, forwardDenied, issued, proofs, signed, lifeline>>

Lock ==
    /\ unlocked /\ phoneRequired /\ locks + blocks + targetMut = 0
    /\ unlocked' = FALSE /\ locks' = 1 /\ lockEpoch' = lockEpoch + 1
    /\ logins' = {l \in logins : l.state # "held"}
    /\ grants' = {}
    /\ UNCHANGED <<follows, blocked, blockEpoch, blocks, targetGen, targetMut,
                   phoneRequired, forwardDenied, issued, proofs, signed, lifeline>>

Unlock ==
    /\ ~unlocked /\ unlocked' = TRUE
    /\ UNCHANGED <<follows, blocked, lockEpoch, blockEpoch, locks, blocks, targetGen, targetMut,
                   phoneRequired, forwardDenied, issued, logins, proofs, grants, signed, lifeline>>

Block ==
    /\ phoneRequired /\ locks + blocks + targetMut = 0 /\ blocks' = 1
    /\ blocked' = {"a"}
    /\ blockEpoch' = [blockEpoch EXCEPT !["a"] = @ + 1]
    /\ logins' = {l \in logins : l.caller # "a" \/ l.state # "held"}
    /\ grants' = {g \in grants : g.caller # "a"}
    /\ UNCHANGED <<follows, unlocked, lockEpoch, locks, targetGen, targetMut,
                   phoneRequired, forwardDenied, issued, proofs, signed, lifeline>>

Unblock ==
    /\ blocked # {} /\ blocked' = {}
    /\ UNCHANGED <<follows, unlocked, lockEpoch, blockEpoch, locks, blocks, targetGen, targetMut,
                   phoneRequired, forwardDenied, issued, logins, proofs, grants, signed, lifeline>>

\* scro ssh dial opens, renews or closes machine a's connection by what
\* /v1/dial-check answers, and closes it when its lease ran out unrenewed.
DialCheck ==
    /\ follows = "connection"
    /\ IF MayAct("a") THEN lease' = LeaseTicks /\ overdue' = 0 /\ cut' = FALSE
       ELSE /\ lease > 0 /\ lease' = 0 /\ overdue' = 0 /\ cut' = TRUE
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, logins, proofs, grants, signed>>

Tick ==
    /\ lease > 0
    /\ lease' = IF Fault = "keepOpen" THEN lease ELSE lease - 1
    /\ cut' = (lease' = 0 /\ ~MayAct("a"))
    /\ overdue' = IF lease' = 0 THEN 0 ELSE IF MayAct("a") \/ overdue > LeaseTicks THEN overdue ELSE overdue + 1
    /\ UNCHANGED <<authority, phoneRequired, forwardDenied, issued, logins, proofs, grants, signed>>

Next ==
    \/ \E c \in Callers, named \in Hosts, proven \in Hosts \cup {"none"}, forwarded \in BOOLEAN : Start(c, named, proven, forwarded)
    \/ \E nonce \in 1..MaxLogins, c \in Callers, host \in Hosts, forwarded, makesGrant, byPhone \in BOOLEAN :
         Tap(nonce, c, host, forwarded, makesGrant, byPhone)
    \/ \E l \in logins : \/ \E p \in proofs : AllowByProof(l, p)
                         \/ \E g \in grants : AllowByGrant(l, g)
                         \/ Answer(l) \/ AllowBare(l) \/ Release(l) \/ SleepPastDeadline(l)
    \/ \E g \in grants : SleepPastGrantExpiry(g)
    \/ TargetDeleteReAdd \/ Lock \/ Unlock \/ Block \/ Unblock \/ DialCheck \/ Tick
    \/ UNCHANGED vars

\* Each signature is for the server that proved its host key in that session.
NoCrossHostOrUnboundSignature == \A s \in signed : s.proven = s.host

\* Each signature rests on an assertion over that caller and server (from a
\* phone passkey whenever phoneRequired holds): over its own nonce, or one
\* that made a grant, which covers GrantUses logins.
NoSignatureWithoutVerifiedPhoneProof ==
    /\ \A s \in signed : \E p \in proofs :
        /\ p.nonce = s.basis /\ p.caller = s.caller /\ p.host = s.host
        /\ p.nonce = s.nonce \/ p.grant
        /\ phoneRequired => p.phone
    /\ \A p \in proofs : Cardinality({s \in signed : s.basis = p.nonce}) <= GrantUses

\* A forwarded login needs an assertion that showed it as forwarded, and the
\* person who denies forwarding makes none.
NoForwardedHopWhenDenied ==
    \A s \in signed : s.forwarded =>
        /\ ~forwardDenied
        /\ \E p \in proofs : p.nonce = s.nonce /\ p.forwarded

\* A login that a lock or a block crossed is never signed, and an open
\* connection outlives one by less than its lease.
NoSignOrActiveLifelineAfterLockOrBlock ==
    /\ \A s \in signed : s.authorized
    /\ overdue < LeaseTicks

NoSignatureAfterDeadline == \A s \in signed : ~s.late /\ ~s.grantExpired /\ ~s.fromLateGrant

NoGrantAfterLockOrBlock ==
    /\ ~unlocked => grants = {}
    /\ \A g \in grants : g.caller \notin blocked

\* A pre-deletion grant for target H1 never survives delete + re-enroll at rev 1.
NoGrantResurrectionAfterTargetDelete ==
    /\ \A g \in grants : g.tgen = HostGen(g.host)
    /\ \A s \in signed : (s.basis # s.nonce) => s.grantTgen = s.signedGen

\* What the guards still allow.
NoTapSigns == ~(\E s \in signed : s.basis = s.nonce)
NoGrantSigns == ~(\E s \in signed : s.basis # s.nonce)
NoForwardSigns == ~(\E s \in signed : s.forwarded)
NoOtherMachineSignsAcrossBlock ==
    ~(\E s \in signed : s.caller = "b" /\ s.besideBlock)
NoSignAfterUnlock == ~(locks = 1 /\ unlocked /\ signed # {} /\ \A s \in signed : s.nonce = 3)
NoLifelineEnds == ~cut
NoBrowserSignsWhenAllowed == ~(\E s \in signed : ~phoneRequired /\ \E p \in proofs : p.nonce = s.basis /\ ~p.phone)
NoSignAfterTargetReAdd == ~(targetMut = 1 /\ \E s \in signed : s.host = "H1" /\ s.signedGen = 2 /\ s.basis = s.nonce)
=============================================================================
