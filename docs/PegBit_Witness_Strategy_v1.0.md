# Omos — The New Path, Explained

**Version:** 1.0 · **Date:** 22 September 2026 · **Status:** Working note
**Owner:** PegBit Technologies Ltd
**Companion to:** `Omos_Evidence_Layer_Pitch_v1.0_Sep2026.html` (the investor-facing version)
**Relates to:** `Omos_Investor_Brief_v1.0_Aug2026.html` (revised on sequencing, not on substance)

> This is the internal reasoning behind the change of direction — why the record
> comes first, why that still ends in infrastructure, and where it could go wrong.
> The pitch document states the position. This one argues it.

---

## Context — why this note exists

The question that started it: *is Omos sustainable in the long run?*

Two problems were found in the August position, and neither is about the quality
of the engineering:

1. **The flagship feature is becoming free.** Forcing an AI to quote real
   sentences and discarding anything unverifiable works — but the major model
   vendors now ship their own versions of it, included in the price. A feature
   that arrives free inside the model is not a business on its own.

2. **It is a services business described as a product business.** Every Omos
   customer to date is served by a product PegBit engineers built for them. That
   grows only by hiring, and it consumes the exact engineers who would otherwise
   build the product. The internal definition document already says this in
   writing.

The infrastructure thesis was **not** the problem. The **order of the build** was.

---

## What changed, in one sentence

**Before:** *"Let us make your AI trustworthy."*
**Now:** *"Let us prove what your AI has been doing."*

Same company, same code, different first sentence — and the second one has a
buyer today.

---

## Why holding the record leads to holding the controls

This is the mechanism. The pitch asserts it; here is the argument.

To keep a record of a company's AI, you have to sit beside every question it
answers. Once you are there, you end up holding three things nobody else has.

### 1. You know what their staff actually ask

Not what the company *thinks* people ask — the real list. That is the raw
material for a test set. Nobody who does not hold the record can build one,
because nobody else has the questions.

### 2. You know where their AI is failing

You can see which answers had no real evidence behind them, and which topics it
refuses. So when you sell the repair — the grounding work that is already built —
you are not pitching an idea. You are showing them their own numbers and quoting
a price to fix them. That is a completely different sales conversation.

### 3. You become very hard to remove

A record has to be continuous to be worth anything. If a customer drops you after
eighteen months, they have an eighteen-month hole in their audit trail that can
never be filled.

That is not technical lock-in. It is **legal** lock-in, and legal lock-in is far
stronger. Software gets replaced. Records do not.

### The consequence

The sequence is not a compromise:

- Recording puts you **next to** the request.
- Fixing the answers forces you **into** the request.
- Once you are in the request, you **are** the infrastructure — you decide which
  model is used, what it may see, and where it runs.

You arrive at exactly the place the August brief wanted. You arrive with a
customer who is already paying.

---

## The ladder

Five rungs, in build order. Each is sold to the same buyer on the same contract,
and each needs the one below it to exist.

| Rung | What it means | Status |
|---|---|---|
| **Record** | Keep the sealed account of what the AI did, beside whatever AI they already run | in build |
| **Test** | Build a test set from their real traffic and score every release | in build |
| **Ground** | Fix the answers the record shows are weak | live |
| **Route** | Decide which model each request goes to, with failover | live |
| **Contain** | Run the whole thing inside their own walls (BYOC / sovereignty) | not built |

**Why this order and not the old one.** The August plan started at the last
rung — the most expensive to build, the hardest to sell, and the one needing the
most trust from a customer who has none yet. This plan starts at the cheapest
rung to build and the easiest to buy, and that rung makes every rung above it
easier to sell.

---

## Why this beats the old sequence

| | Old path | New path |
|---|---|---|
| First thing you must build | Software running inside a bank's own cloud | A connector and a dashboard |
| Who you sell to | A stranger who must trust you with their whole system | A worried risk officer who needs paperwork |
| What they must believe | "Your AI is better than the one we have" | "We have no record, and that is a problem" |
| Budget it comes from | New spend, needs to be argued for | Audit / compliance / risk — already allocated |
| Sale requires an engineer on site | Yes | No |
| If a big vendor copies you | Dead — it was the only feature | Fine — more AI deployed means more to record |

The last row is the real argument. **The old position fought the model vendors.
This one rides them.** The same commoditisation that threatens grounding feeds
the record.

---

## Where this could still go wrong

To be heard before an investor says it.

**You might get mistaken for a logging tool.** There are already companies
selling "AI monitoring" — a crowded, cheap market. The difference is that the
record is *sealed*, designed for an auditor rather than an engineer. If that
distinction does not land in the first thirty seconds, you get priced like a
monitoring tool and the business does not work.

**Their existing compliance vendor might simply add it.** The firms already
selling risk and audit software into banks have the relationship you do not. The
defence is that they cannot easily build the sealed chain or the testing — but it
is a race.

**Deadlines do not make procurement fast.** A regulator's letter creates urgency
in one person. It does not shorten a bank's twelve-month buying process.

**The sovereignty problem turns around and bites you.** A Lagos company asking
regulated foreign firms to hold the record of their AI will be asked exactly the
question Omos was designed to answer for them. The good answer is "run it in your
own cloud" — which is the rung that is not built.

**The entry price is low.** A record is a small purchase. The business only works
if enough customers climb to the second and third rung.

---

## The first ninety days

Three things, in this order. Nothing else.

1. **Make the record work with AI we did not build.** A small piece of software a
   customer installs in an afternoon, which sends the account of what their AI
   was asked and answered. Until this exists, we can only sell to ourselves.
2. **Build the page a risk officer opens.** What the AI was asked this month,
   where it refused, where it was weak, and a sealed export they can hand to an
   auditor. One screen, printable.
3. **Find ten companies that are already worried.** Not a pilot programme — ten
   small paid contracts. What they ask for tells us what rung two should be
   before we build it.

**The measure of success is not revenue.** It is **one customer who installed it
without a PegBit engineer present.** That single event is the difference between
the services company we are and the software company we are raising to become.

---

## The one test that settles it

Do not rely on this reasoning. Call five companies that switched AI on this year
and ask one question:

> *"Can you show me what it has been telling your staff, and prove nobody edited
> that?"*

If they go quiet, the path is real. If they say "yes, our IT team has logs," the
premise is wrong and it has been learned in a week instead of a year.

---

## Open items

- [ ] The ask — amount, runway in months, and the team it funds. Must be written
      from real numbers before the pitch goes to anyone.
- [ ] Pricing. The tiers in the pitch are deliberately blank; numbers must come
      from the first ten conversations.
- [ ] **Verify the regulatory deadlines independently.** The claim that AI rules
      require record-keeping and test evidence is the load-bearing beam of this
      whole path, and it has not been checked against primary sources. A wrong
      date in a pitch is expensive.
- [ ] Decide the answer to the data-residency objection before the first foreign
      conversation, not during it.

---

*Omos — a PegBit Technologies venture. Built in Lagos, Nigeria; designed as
infrastructure for anywhere.*
