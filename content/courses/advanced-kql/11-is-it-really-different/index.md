+++
title = "Module 11: Is it really different? Prove it with welch_test()"
description = "Use a statistical test and entropy to tell a real difference from luck."
weight = 110
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Use a statistical test and entropy to tell a real difference from luck."
draft = false
+++

- **You'll find:** malware on a laptop that looks up 3,000 random names in one night.
- **Functions:** `welch_test()`, `variance()`, text entropy with `mv-apply`
- **Table:** `DnsEvents`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/)

## The situation

Some malware makes up thousands of random names for its server every day, and the attacker only has to register one or two of them. Blocking the names is useless, because tomorrow there's a new list. This is called a domain generation algorithm.

You want to find computers that look up random names. The popular way is to measure how random a name looks, using **entropy**. That's a number that goes up when a text has many different characters and no favorites: `aaaaaaaa` scores 0, and `x7k2q9wd` scores 3.

```SQL
let Suspicious = DnsEvents
    | distinct Name
    | extend Label = tostring(split(Name, ".")[0])
    | mv-apply Letter = extract_all(@"(.)", Label) to typeof(string) on (
        summarize N = count() by Letter
        | summarize Total = sum(N), Sum = sum(N * log2(N))
        | project Entropy = log2(Total) - Sum / Total)
    | where Entropy >= 3
    | project Name;
DnsEvents
| where Name in (Suspicious)
| summarize Names = dcount(Name) by ClientIP
| summarize Computers = count(), With50OrMore = countif(Names >= 50), Most = max(Names)
```

| Computers | With50OrMore | Most |
| ---: | ---: | ---: |
| 1,200 | 1,167 | 3,311 |

`mv-apply` runs a small query on each name ([module 7](/courses/advanced-kql/07-slow-changes/) introduces it), and [How it works](#how-it-works) explains the formula inside.

All 1,200 computers look up random-looking names, and nearly all of them look up 50 or more. The reason is a content delivery network that uses names like `437945bcfa7ef3fc.cdn.fabrikam0.example`. They're random, they're everywhere, and they're harmless.

Raising the limit doesn't help. At 3.5 you catch 1,792 of the 3,000 malicious names, and 1,916 harmless ones with them. Microsoft had machine learning models for this in Microsoft Sentinel, and discontinued them in March 2026 "due to low quality of results".

**There's a better question: do the names exist?** The delivery network's names always resolve. The malware is guessing, so almost all of its lookups fail. Everybody has some failed lookups, though. When is a computer's share *really* higher than usual, and when is it bad luck?

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `welch_test()` | The groups have very different volumes, so you can't compare their shares directly | One computer made 27 lookups, another 2,198 |
| `welch_test()` | The difference is too small to see, and you want to know if chance could explain it | Failed lookups went from 2% to 7% |
| Entropy | You want to describe names, or add one more reason to a finding | "They fail, and they look random too" |

### When not to use it

- **The difference is obvious.** If a computer goes from 2% to 91%, you don't need a test. A limit on the share and a minimum count find it, and are easier to explain. That's true for the attack in this lab.
- **You want to know how big or how bad something is.** The test only says whether it's likely to be chance. With enough rows, a tiny and boring difference is "significant" too.
- **You only have a few events.** With two or three rows on one side, the answer isn't worth much, and it can be badly wrong.
- **Time of day matters.** The test compares two averages and knows nothing about rhythms. For that, use [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/).

## How it works

Imagine two computers. On one, 1 of 4 lookups failed. On the other, 250 of 1,000. Both have a share of 25%. A single typo explains the first one. The second one needs a better explanation.

`welch_test()` puts that feeling into a number. For each side you give it three things: the **average**, how much the values **vary**, and **how many** there are. You get back a **p-value** between 0 and 1.

The p-value answers this question: *if there were no real difference between the two, how often would chance alone give me a gap at least this big?* A p-value of 0.03 means about 3 times in 100.

It does **not** mean:

- that there's a 97% chance of an attack
- that the difference is big
- that anything is wrong

**Variance** is the usual way to say how much values vary: the average of the squared distances from the average. You don't have to calculate it, because `variance()` does.

The trick that makes this work for lookups is to score each one: 1 if it failed, 0 if it didn't. The average of those is the share that failed.

**Entropy** comes from counting letters. For each letter, take its share of the name and multiply it by `log2(1 / share)`, which is bigger for rarer letters. Add those up. In `x7k2q9wd`, each of the 8 letters has a share of 1/8, and `log2(8)` is 3, so you get 8 × 1/8 × 3 = 3. The query does the same sum in a shorter form: `N` is how often a letter appears, and `Total` is the length of the name.

The length sets a ceiling: the highest possible score is `log2(length)`. A name with fewer than 8 characters can never reach 3, however random it is.

{{< chart >}}
type: 'bar',
data: {"labels": ["0.75", "1", "1.25", "1.5", "1.75", "2", "2.25", "2.5", "2.75", "3", "3.25", "3.5", "3.75", "4"], "datasets": [{"type": "line", "label": "Ordinary names", "data": [3.5, 0.0, 9.0, 0.0, 10.0, 7.5, 45.0, 7.2, 18.0, 0.0, 0.0, 0.0, 0.0, 0.0], "borderColor": "#8a8a8a", "backgroundColor": "#8a8a8a", "borderWidth": 2, "pointRadius": 0, "order": 1}, {"type": "line", "label": "Hashed names from the content delivery network", "data": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.2, 1.8, 12.5, 39.5, 35.9, 9.7, 0.3, 0.0], "borderColor": "#257de0", "backgroundColor": "#257de0", "borderWidth": 2, "pointRadius": 0, "order": 1}, {"type": "line", "label": "The random names from wks-0388", "data": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.2, 1.5, 11.4, 27.1, 41.3, 17.4, 1.0], "borderColor": "#f47230", "backgroundColor": "#f47230", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "How random the names look: share of names (%) by entropy" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "0.75", "1": "1", "2": "1.25", "3": "1.5", "4": "1.75", "5": "2", "6": "2.25", "7": "2.5", "8": "2.75", "9": "3", "10": "3.25", "11": "3.5", "12": "3.75", "13": "4"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 50 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Share of names by entropy, for three groups. Ordinary names stay below 3. The hashed names from the content delivery network and the random names from wks-0388 both sit mostly between 3 and 4, with a large overlap.</p>

The gray line is easy to separate. The other two aren't, and that's why entropy alone didn't work.

## Build it step by step

### Step 1: Compare each computer with itself

Take 14 November, and use the 13 days before it as the baseline:

```SQL
let Day = datetime(2026-11-14);
let Lookups = DnsEvents
    | where TimeGenerated between (datetime(2026-11-01) .. datetime(2026-11-15))
    | extend Failed = iff(ResultCode == 3, 1.0, 0.0);
let Before = Lookups
    | where TimeGenerated < Day
    | summarize UsualShare = avg(Failed) by ClientIP;
Lookups
| where TimeGenerated >= Day
| summarize Count = count(), Share = avg(Failed) by ClientIP
| join kind=inner Before on ClientIP
| where Share >= 0.1
| project ClientIP, Count, FailedPercent = round(100 * Share, 1), UsualPercent = round(100 * UsualShare, 1)
| top 5 by FailedPercent
```

`ResultCode` 3 means NXDOMAIN: the name doesn't exist.

| ClientIP | Count | FailedPercent | UsualPercent |
| --- | ---: | ---: | ---: |
| 10.20.1.139 | 2,198 | 91.4 | 2.3 |
| 10.20.2.165 | 27 | 14.8 | 3.2 |
| 10.20.2.77 | 27 | 14.8 | 1.6 |
| 10.20.3.213 | 16 | 12.5 | 2.8 |
| 10.20.0.235 | 33 | 12.1 | 2.5 |

There it is, on top, with 91%. The query finds 17 computers in total. The other 16 are noise: they did very little that Saturday, and with only 27 lookups, 4 failures already give you 15%.

You could add `Count >= 100` and be done, and for this attack that's a perfectly good rule. We'll make the attacker quieter in step 4.

### Step 2: Add the test

```SQL
let Day = datetime(2026-11-14);
let Lookups = DnsEvents
    | where TimeGenerated between (datetime(2026-11-01) .. datetime(2026-11-15))
    | extend Failed = iff(ResultCode == 3, 1.0, 0.0);
let Before = Lookups
    | where TimeGenerated < Day
    | summarize UsualCount = count(), UsualShare = avg(Failed), UsualVariance = variance(Failed) by ClientIP;
Lookups
| where TimeGenerated >= Day
| summarize Count = count(), Share = avg(Failed), Variance = variance(Failed) by ClientIP
| join kind=inner Before on ClientIP
| extend PValue = welch_test(Share, Variance, Count, UsualShare, UsualVariance, UsualCount)
| summarize Computers = count(), Below005 = countif(PValue < 0.05), LowerThanUsual = countif(PValue < 0.05 and Share < UsualShare), NoFailures = countif(PValue < 0.05 and Share == 0), HigherThanUsual = countif(PValue < 0.05 and Share > UsualShare)
```

| Computers | Below005 | LowerThanUsual | NoFailures | HigherThanUsual |
| ---: | ---: | ---: | ---: | ---: |
| 1,200 | 453 | 451 | 450 | 2 |

A p-value below 0.05 is the classic limit for "significant". It just flagged 453 of your 1,200 computers. Two things went wrong:

**1. The test looks both ways.** 451 of them are *lower* than usual. You're only interested in higher, so ask for `Share > UsualShare`.

**2. It believes a sample without any variation.** 450 computers had no failed lookups at all that day. Their variance is 0, and the test reads that as "this is exactly 0%, every time, guaranteed". On a quiet Saturday with 20 lookups and a usual share of 2.5%, zero failures is what you'd expect. The same thing happens the other way around: 2 failures out of 2 also has a variance of 0, and gives you a p-value of 0. **That's why you always need a minimum count.**

### Step 3: Pay for the number of questions you asked

Now two computers are left below 0.05. One is the attack, and the other is `10.20.0.12` with a p-value of 0.007. Should you investigate?

If you ask one question, 0.007 is impressive. You asked 1,200. Buy one lottery ticket and winning is a surprise. Buy 1,200 and it's less of one. This is called the **multiple comparisons problem**.

The simplest fix is to divide the limit by the number of tests: 0.05 / 1,200 is about 0.000042. It's called the Bonferroni correction.

```SQL
let Day = datetime(2026-11-14);
let Lookups = DnsEvents
    | where TimeGenerated between (datetime(2026-11-01) .. datetime(2026-11-15))
    | extend Failed = iff(ResultCode == 3, 1.0, 0.0);
let Before = Lookups
    | where TimeGenerated < Day
    | summarize UsualCount = count(), UsualShare = avg(Failed), UsualVariance = variance(Failed) by ClientIP;
let Today = materialize(
    Lookups
    | where TimeGenerated >= Day
    | summarize Count = count(), Share = avg(Failed), Variance = variance(Failed) by ClientIP);
let Limit = 0.05 / toscalar(Today | count);
Today
| join kind=inner Before on ClientIP
| where Count >= 30 and Share >= UsualShare + 0.05
| extend PValue = welch_test(Share, Variance, Count, UsualShare, UsualVariance, UsualCount)
| where PValue < Limit
| project ClientIP, Count, FailedPercent = round(100 * Share, 1), UsualPercent = round(100 * UsualShare, 1), PValue
```

| ClientIP | Count | FailedPercent | UsualPercent | PValue |
| --- | ---: | ---: | ---: | ---: |
| 10.20.1.139 | 2,198 | 91.4 | 2.3 | 0 |

One computer. The p-value isn't really 0, just too small to write down.

The `where` line before the test asks for enough lookups, and for a difference that's **big enough to care about**: at least 5 percentage points. The test then asks if it's **real**. You need both. Count the computers for the limit *before* you filter, since you looked at all of them.

### Step 4: Make the attacker quieter

At 91%, everything works. So let's pretend that the malware tried only about 30 names instead of 3,000. This query keeps one in 100 of the random names and drops the rest. `hash(Name, 100)` turns each name into a number from 0 to 99 ([module 8](/courses/advanced-kql/08-beaconing/) uses it too), and `row_number()` numbers the sorted rows, so you can compare two rankings:

```SQL
let Day = datetime(2026-11-14);
let Lookups = DnsEvents
    | where TimeGenerated between (datetime(2026-11-01) .. datetime(2026-11-15))
    | where not(Name matches regex @"^[a-z0-9]{12,18}\.example$") or hash(Name, 100) == 0
    | extend Failed = iff(ResultCode == 3, 1.0, 0.0);
let Before = Lookups
    | where TimeGenerated < Day
    | summarize UsualCount = count(), UsualShare = avg(Failed), UsualVariance = variance(Failed) by ClientIP;
Lookups
| where TimeGenerated >= Day
| summarize Count = count(), Share = avg(Failed), Variance = variance(Failed) by ClientIP
| join kind=inner Before on ClientIP
| where Share > UsualShare
| extend PValue = welch_test(Share, Variance, Count, UsualShare, UsualVariance, UsualCount)
| sort by Share desc
| extend RankByShare = row_number()
| sort by PValue asc
| extend RankByTest = row_number()
| where RankByShare <= 5 or RankByTest <= 2
| project ClientIP, Count, FailedPercent = round(100 * Share, 1), PValue = round(PValue, 6), RankByShare, RankByTest
```

| ClientIP | Count | FailedPercent | PValue | RankByShare | RankByTest |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10.20.1.139 | 216 | 12.0 | 0.000018 | 5 | 1 |
| 10.20.0.12 | 229 | 7.0 | 0.00671 | 76 | 2 |
| 10.20.2.77 | 27 | 14.8 | 0.068882 | 2 | 4 |
| 10.20.0.235 | 33 | 12.1 | 0.107724 | 4 | 10 |
| 10.20.2.165 | 27 | 14.8 | 0.108935 | 1 | 11 |
| 10.20.3.213 | 16 | 12.5 | 0.274598 | 3 | 63 |

**This is what the test is for.** The share puts the malware in fifth place, behind four computers that made between 16 and 33 lookups each. The test puts it in first place, with a p-value of 0.000018, which is below the limit of 0.000042. Second place is far behind.

**We were also a little lucky.** `hash()` can pick 100 different samples, so we tried them all. The laptop came first every time, but it was below the limit in only 53 of them. At about 20 random names a day, the ranking is reliable and the alert is a coin flip.

With one name in 200, the laptop was below the limit in 1 sample out of 200. No amount of statistics finds 10 failures that look like everyone else's. For that you need a different signal.

### Step 5: Bring entropy back

Entropy was a bad way to find the computer. It's a good second question, if you only ask it about names that **don't exist**:

```SQL
DnsEvents
| where ResultCode == 3
| distinct ClientIP, Name
| extend Label = tostring(split(Name, ".")[0])
| mv-apply Letter = extract_all(@"(.)", Label) to typeof(string) on (
    summarize N = count() by Letter
    | summarize Total = sum(N), Sum = sum(N * log2(N))
    | project Entropy = log2(Total) - Sum / Total)
| summarize MissingNames = count(), RandomLooking = countif(Entropy >= 3), Examples = make_set_if(Name, Entropy >= 3, 3) by ClientIP
| where RandomLooking >= 10
```

| ClientIP | MissingNames | RandomLooking | Examples |
| --- | ---: | ---: | --- |
| 10.20.1.139 | 3,046 | 2,945 | ztsvjjawxmf0.example, 8glo1onlivim.example, 5ssoq6qntfcylt6.example |

One computer in the whole month, and two weak signals did it together. The delivery network looks random but always resolves. Everybody else's failed lookups are for boring names such as `wpad4.corp.example`.

In this lab, only the malware is both random and wrong. In your network, browsers can be too. Edge has a [check for networks that redirect unknown names](https://learn.microsoft.com/deployedge/microsoft-edge-policies/dnsinterceptionchecksenabled), which adds DNS traffic at startup and when the DNS settings change. Whether it's on by default depends on the version. In Chromium, which Edge and Chrome are built on, that check [looked up three random names](https://blog.apnic.net/2020/08/21/chromiums-impact-on-root-dns-traffic) of 7 to 15 letters when APNIC studied it in 2020. Those names have no dot, so leave out names without one, and count per day instead of per month.

This is simpler than the test, and in this lab it's just as good. Its weak spots are short names and malware that glues dictionary words together, because `bluetablerunner` doesn't look random. The test doesn't care what the names look like.

### Step 6: Did any of them exist?

The guesses that worked are where the malware found its server:

```SQL
let Known = DnsEvents
    | where ClientIP != "10.20.1.139"
    | distinct Name;
DnsEvents
| where ClientIP == "10.20.1.139" and ResultCode == 0
| where TimeGenerated between (datetime(2026-11-14 16:00) .. datetime(2026-11-15 04:00))
| where Name !in (Known)
| project TimeGenerated, Name, IPAddresses
| order by TimeGenerated asc
```

| TimeGenerated | Name | IPAddresses |
| --- | --- | --- |
| 15 Nov 02:30 | 3o2pw8lxbg5amxd.example | 198.19.88.12 |
| 15 Nov 03:24 | lhs70irkuh889na487.example | 198.19.88.12 |
| 15 Nov 03:31 | cjt8k6m99rtrxu.example | 198.19.88.12 |

Three names, all with the same address. That's the one to block, and the one to search for in the rest of your logs. The computer is `wks-0388`.

## Tune it

- **Minimum count and minimum difference.** Start with 30 lookups and 5 percentage points. If you get too many alerts, raise the difference and leave the p-value alone.
- **Rows aren't independent.** The test assumes that every row is a separate event. In real life one missing name is often retried ten times in a second. Count each name once per hour first, or your p-values will look far more certain than they are.
- **An attack that's already in the baseline.** If the malware has been there for two weeks, it's part of "usual". Compare with other computers as well, which is [module 3](/courses/advanced-kql/03-compared-to-whom/).
- **Other uses.** You can test any two averages, such as the size of uploads before and after a change. Use the value itself instead of 0 and 1.
- **Bonferroni is strict.** It keeps false alarms down, and misses quiet attacks. When you're hunting, sort by p-value and read from the top.

## Take it to production

DNS logs reach advanced hunting through Microsoft Sentinel. Older setups fill `DnsEvents`. The current connector, **Windows DNS Events via AMA**, writes to `ASimDnsActivityLogs` with different column names, so the first lines of this query translate them:

```SQL
let Dns = DnsEvents
    | where TimeGenerated > ago(14d)
    | project TimeGenerated, ClientIP, Name, ResultCode;
// For the newer connector, use this instead:
// let Dns = ASimDnsActivityLogs
//     | where TimeGenerated > ago(14d) and EventSubType == "response"
//     | project TimeGenerated, ClientIP = SrcIpAddr, Name = DnsQuery, ResultCode = iff(EventResultDetails == "NXDOMAIN", 3, 0);
let Lookups = materialize(
    Dns
    | where Name contains "." and isnotempty(ClientIP) and ClientIP != "127.0.0.1"
    | summarize TimeGenerated = max(TimeGenerated) by ClientIP, Name, Hour = bin(TimeGenerated, 1h), Failed = iff(ResultCode == 3, 1.0, 0.0));
let Before = Lookups
    | where TimeGenerated <= ago(1d)
    | summarize UsualCount = count(), UsualShare = avg(Failed), UsualVariance = variance(Failed) by ClientIP;
let Today = materialize(
    Lookups
    | where TimeGenerated > ago(1d)
    | summarize arg_max(TimeGenerated, LastName = Name), Count = count(), Share = avg(Failed), Variance = variance(Failed), MissingNames = dcountif(Name, Failed == 1.0), Examples = make_set_if(Name, Failed == 1.0, 10) by ClientIP);
let Limit = 0.05 / toscalar(Today | count);
Today
| join kind=inner Before on ClientIP
| where Count >= 30 and UsualCount >= 100 and Share >= UsualShare + 0.05
| extend PValue = welch_test(Share, Variance, Count, UsualShare, UsualVariance, UsualCount)
| where PValue < Limit
| project TimeGenerated, ClientIP, Count, MissingNames, FailedPercent = round(100 * Share, 1), UsualPercent = round(100 * UsualShare, 1), PValue, Examples
```

What changed from the lab version:

- **`ago()` replaces the fixed dates.** The last day is tested, and the 13 days before it are the baseline.
- **It counts each name once per hour.** That takes care of the retries from the tuning section, and makes the DNS table a lot smaller.
- **It leaves out names without a dot,** because of the browsers from step 5. If your DNS log shows those names with your own domain added at the end, filter on that too.
- **It asks for at least 100 lookups in the baseline,** so new computers don't alert on their first day.

Before you turn it on:

- **Schedule it every 24 hours** ([why, and how to overlap the runs](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)), with a lookback of 14 days. You can choose the lookback yourself when a custom detection only uses Microsoft Sentinel data. The fixed lookback periods are for Defender data.
- **`ClientIP` is an address, not a computer.** Addresses move around. Look up who had it at that time, for example in `DeviceNetworkInfo`, before you isolate anything.
- **Check where you're logging.** If your computers ask a local DNS server that forwards to a central one, the central log shows the local server as the client.
- **What you'll find first.** A laptop that lost its VPN, a wrong search suffix, a server looking for a machine you retired, and browsers or security products that look up made-up names on purpose. Read the `Examples` column first.

## Your turn

In step 3 we left a computer behind. `10.20.0.12` had 7% failed lookups on 14 November, three times its usual share, with a p-value of 0.007.

1. How many computers would you expect below 0.007 by pure chance, if you test 1,200?
2. Look at the names that failed. Is this computer a problem?

<details>
<summary>Show the answer</summary>

1,200 × 0.007 is about 8. The test looks both ways, so about 4 of those would have more failures than usual. We found two, and one of them is the malware. One more is no surprise at all, even before you look at it.

(Don't expect the count to match exactly. In the other direction, 450 computers are below 0.007. Those are the ones without any failures, which you already know to ignore.)

```SQL
DnsEvents
| where ClientIP == "10.20.0.12" and ResultCode == 3
| where TimeGenerated between (datetime(2026-11-14) .. datetime(2026-11-15))
| summarize Lookups = count() by Name
| extend OtherComputers = toscalar(DnsEvents | where ResultCode == 3 and Name startswith "wpad" and ClientIP != "10.20.0.12" | distinct ClientIP | count)
| order by Lookups desc
```

There are 16 failed lookups for 13 names, and every one of them looks like `wpad8.corp.example`. All 1,199 other computers fail on the same kind of name. It's a computer looking for its proxy settings.

A low p-value told you where to look. The names told you what it was.

</details>

## Read more

- [welch_test()](https://learn.microsoft.com/kusto/query/welch-test-function), [variance()](https://learn.microsoft.com/kusto/query/variance-aggregation-function) and [mv-apply](https://learn.microsoft.com/kusto/query/mv-apply-operator) on Microsoft Learn
- [Windows DNS Events via AMA](https://learn.microsoft.com/azure/sentinel/connect-dns-ama) and the [ASimDnsActivityLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/asimdnsactivitylogs) table
- [Anomalies detected by the Microsoft Sentinel machine learning engine](https://learn.microsoft.com/azure/sentinel/anomalies-reference), including the ones that were discontinued
- [Create custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules), including lookback for Microsoft Sentinel data

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/11-is-it-really-different).
