------------------------- MODULE SshHostboundSign -------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Fault

\* The proxy process signs an SSH login only for the server that proved its
\* host key, after a passkey assertion over that login's own nonce, or under a
\* grant such an assertion made. The gate process is the adversary here: it may
\* answer any login with any assertion the person ever made, in any order.
\*
\* Two machines, two servers, three logins, and one lock or one block. Each
\* property speaks of one assertion at a time, so the person makes one. A grant
\* covers two logins, the approved one included. A behavior follows either the
\* logins or machine a's open connection: they share only the lock and the block.
Callers == {"a", "b"}
Hosts == {"H1", "H2"}
MaxLogins == 3
GrantUses == 2
LeaseTicks == 2

VARIABLES
    follows,       \* "logins" or "connection"
    unlocked, blocked, lockEpoch, blockEpoch, locks, blocks,
    forwardDenied, \* the person or the policy lets no forwarded login through
    issued,        \* nonces handed out: one per login
    logins,        \* logins the proxy process holds or is about to sign
    proofs,        \* assertions the person made over what their phone showed
    grants,        \* grants the proxy process verified
    signed,        \* signatures that left the proxy process
    lease, overdue \* machine a's open connection through scro ssh dial

vars == <<follows, unlocked, blocked, lockEpoch, blockEpoch, locks, blocks, forwardDenied,
          issued, logins, proofs, grants, signed, lease, overdue>>
authority == <<follows, unlocked, blocked, lockEpoch, blockEpoch, locks, blocks>>
lifeline == <<lease, overdue>>

Epoch(c) == lockEpoch + blockEpoch[c]
MayAct(c) == unlocked /\ c \notin blocked

Init ==
    /\ follows \in {"logins", "connection"}
    /\ unlocked = TRUE /\ blocked = {}
    /\ lockEpoch = 0 /\ blockEpoch = [c \in Callers |-> 0]
    /\ locks = 0 /\ blocks = 0
    /\ forwardDenied \in BOOLEAN
    /\ issued = 0 /\ logins = {} /\ proofs = {} /\ grants = {} /\ signed = {}
    /\ lease = 0 /\ overdue = 0

\* A client asks for a signature that names the server `named`. The session it
\* shows was bound by `proven`, or by no server.
Start(c, named, proven, forwarded) ==
    /\ follows = "logins" /\ issued < MaxLogins
    /\ MayAct(c)
    /\ proven = named \/ Fault = "skipBind"
    /\ c = "b" => named = "H1" /\ ~forwarded \* machine b is there to be left alone
    /\ issued' = issued + 1
    /\ logins' = logins \cup {[nonce |-> issued + 1, caller |-> c, host |-> named, proven |-> proven,
                               forwarded |-> forwarded, epoch |-> Epoch(c), late |-> FALSE,
                               state |-> "held", basis |-> 0]}
    /\ UNCHANGED <<authority, forwardDenied, proofs, grants, signed, lifeline>>

\* The person approves what the phone shows. A corrupt gate process may show
\* any login beside any nonce.
Tap(nonce, c, host, forwarded, makesGrant) ==
    /\ proofs = {}
    /\ nonce \in 1..issued
    /\ forwarded => ~forwardDenied /\ ~makesGrant
    /\ proofs' = proofs \cup {[nonce |-> nonce, caller |-> c, host |-> host,
                               forwarded |-> forwarded, grant |-> makesGrant]}
    /\ UNCHANGED <<authority, forwardDenied, issued, logins, grants, signed, lifeline>>

Proves(p, l) ==
    /\ p.nonce = l.nonce \/ Fault = "anyNonce"
    /\ p.caller = l.caller
    /\ p.host = l.host \/ Fault = "anyTarget"
    /\ p.forwarded = l.forwarded \/ Fault = "ignoreForward"

\* The gate process answered. Taking l out of the held logins spends its nonce,
\* and a lock or a block no longer finds it there.
Answer(l) ==
    /\ l \in logins /\ l.state = "held"
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.state = "answered"]}
    /\ UNCHANGED <<authority, forwardDenied, issued, proofs, grants, signed, lifeline>>

\* The answer allows l with assertion p.
AllowByProof(l, p) ==
    /\ l \in logins /\ l.state = "answered"
    /\ Proves(p, l)
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.state = "checked", !.basis = p.nonce]}
    /\ grants' = IF p.grant /\ (l.epoch = Epoch(l.caller) \/ Fault = "grantAfterBlock")
                    /\ \A g \in grants : g.basis # p.nonce
                 THEN grants \cup {[basis |-> p.nonce, caller |-> p.caller, host |-> p.host, left |-> GrantUses - 1]}
                 ELSE grants
    /\ UNCHANGED <<authority, forwardDenied, issued, proofs, signed, lifeline>>

\* The answer allows l under a grant id.
AllowByGrant(l, g) ==
    /\ l \in logins /\ l.state = "answered"
    /\ g \in grants /\ g.left > 0
    /\ ~l.forwarded
    /\ g.caller = l.caller /\ g.host = l.host
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.state = "checked", !.basis = g.basis]}
    /\ grants' = IF Fault = "endlessGrant" THEN grants ELSE (grants \ {g}) \cup {[g EXCEPT !.left = @ - 1]}
    /\ UNCHANGED <<authority, forwardDenied, issued, proofs, signed, lifeline>>

\* The answer allows l and shows nothing.
AllowBare(l) ==
    /\ Fault = "trustGate"
    /\ l \in logins /\ l.state = "answered"
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.state = "checked"]}
    /\ UNCHANGED <<authority, forwardDenied, issued, proofs, grants, signed, lifeline>>

\* The last check before the signature leaves.
Release(l) ==
    /\ l \in logins /\ l.state = "checked"
    /\ logins' = logins \ {l}
    /\ LET ok == /\ MayAct(l.caller) \/ Fault = "skipRecheck"
                 /\ l.epoch = Epoch(l.caller) \/ Fault \in {"skipRecheck", "skipEpoch"}
                 /\ ~l.late \/ Fault = "timerOnly"
       IN signed' = IF ok THEN signed \cup {[nonce |-> l.nonce, caller |-> l.caller, host |-> l.host, proven |-> l.proven,
                                            forwarded |-> l.forwarded, basis |-> l.basis, late |-> l.late,
                                            authorized |-> MayAct(l.caller) /\ l.epoch = Epoch(l.caller)]}
                          ELSE signed
    /\ UNCHANGED <<authority, forwardDenied, issued, proofs, grants, lifeline>>

\* The hold's deadline passes while the machine sleeps, so no timer fired.
SleepPastDeadline(l) ==
    /\ l \in logins /\ l.nonce = 1 /\ ~l.late \* one login is enough
    /\ logins' = (logins \ {l}) \cup {[l EXCEPT !.late = TRUE]}
    /\ UNCHANGED <<authority, forwardDenied, issued, proofs, grants, signed, lifeline>>

Lock ==
    /\ unlocked /\ locks + blocks = 0
    /\ unlocked' = FALSE /\ locks' = 1 /\ lockEpoch' = lockEpoch + 1
    /\ logins' = {l \in logins : l.state # "held"}
    /\ grants' = {}
    /\ UNCHANGED <<follows, blocked, blockEpoch, blocks, forwardDenied, issued, proofs, signed, lifeline>>

Unlock ==
    /\ ~unlocked /\ unlocked' = TRUE
    /\ UNCHANGED <<follows, blocked, lockEpoch, blockEpoch, locks, blocks, forwardDenied, issued, logins, proofs, grants, signed, lifeline>>

Block ==
    /\ locks + blocks = 0 /\ blocks' = 1
    /\ blocked' = {"a"}
    /\ blockEpoch' = [blockEpoch EXCEPT !["a"] = @ + 1]
    /\ logins' = {l \in logins : l.caller # "a" \/ l.state # "held"}
    /\ grants' = {g \in grants : g.caller # "a"}
    /\ UNCHANGED <<follows, unlocked, lockEpoch, locks, forwardDenied, issued, proofs, signed, lifeline>>

Unblock ==
    /\ blocked # {} /\ blocked' = {}
    /\ UNCHANGED <<follows, unlocked, lockEpoch, blockEpoch, locks, blocks, forwardDenied, issued, logins, proofs, grants, signed, lifeline>>

\* scro ssh dial opens, renews or closes machine a's connection by what
\* /v1/dial-check answers, and closes it when its lease ran out unrenewed.
DialCheck ==
    /\ follows = "connection"
    /\ IF MayAct("a") THEN lease' = LeaseTicks /\ overdue' = 0
       ELSE /\ lease > 0 /\ lease' = 0 /\ overdue' = 0
    /\ UNCHANGED <<authority, forwardDenied, issued, logins, proofs, grants, signed>>

Tick ==
    /\ lease > 0
    /\ lease' = IF Fault = "keepOpen" THEN lease ELSE lease - 1
    /\ overdue' = IF lease' = 0 THEN 0 ELSE IF MayAct("a") \/ overdue > LeaseTicks THEN overdue ELSE overdue + 1
    /\ UNCHANGED <<authority, forwardDenied, issued, logins, proofs, grants, signed>>

Next ==
    \/ \E c \in Callers, named \in Hosts, proven \in Hosts \cup {"none"}, forwarded \in BOOLEAN : Start(c, named, proven, forwarded)
    \/ \E nonce \in 1..MaxLogins, c \in Callers, host \in Hosts, forwarded, makesGrant \in BOOLEAN : Tap(nonce, c, host, forwarded, makesGrant)
    \/ \E l \in logins : \/ \E p \in proofs : AllowByProof(l, p)
                         \/ \E g \in grants : AllowByGrant(l, g)
                         \/ Answer(l) \/ AllowBare(l) \/ Release(l) \/ SleepPastDeadline(l)
    \/ Lock \/ Unlock \/ Block \/ Unblock \/ DialCheck \/ Tick
    \/ UNCHANGED vars

\* Each signature is for the server that proved its host key in that session.
NoCrossHostOrUnboundSignature == \A s \in signed : s.proven = s.host

\* Each signature rests on an assertion over that caller and server: over its
\* own nonce, or one that made a grant, which covers GrantUses logins.
NoSignatureWithoutVerifiedPhoneProof ==
    /\ \A s \in signed : \E p \in proofs :
        /\ p.nonce = s.basis /\ p.caller = s.caller /\ p.host = s.host
        /\ p.nonce = s.nonce \/ p.grant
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

NoSignatureAfterDeadline == \A s \in signed : ~s.late

NoGrantAfterLockOrBlock ==
    /\ ~unlocked => grants = {}
    /\ \A g \in grants : g.caller \notin blocked

\* What the guards still allow.
NoTapSigns == ~(\E s \in signed : s.basis = s.nonce)
NoGrantSigns == ~(\E s \in signed : s.basis # s.nonce)
NoForwardSigns == ~(\E s \in signed : s.forwarded)
NoOtherMachineSignsAcrossBlock ==
    ~(\E s \in signed : s.caller = "b" /\ blocked = {"a"})
NoSignAfterUnlock == ~(locks = 1 /\ unlocked /\ signed # {} /\ \A s \in signed : s.nonce = 3)
NoLifelineEnds == ~(lease = 1 /\ overdue = 1)
=============================================================================
