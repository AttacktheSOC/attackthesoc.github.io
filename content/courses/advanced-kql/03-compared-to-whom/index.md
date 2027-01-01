+++
title = "Module 3: Compared to whom? Peer groups, surprise and jaccard_index()"
description = "Compare people with their department, and find the account that suddenly acts like an engineer."
weight = 30
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Compare people with their department, and find the account that suddenly acts like an engineer."
draft = false
+++

- **You'll find:** a Finance account that starts using Azure PowerShell, the Azure portal and GitHub, on the day it happens.
- **Functions:** `dcount()`, `log2()`, `jaccard_index()`, `make_set()`, `lookup`
- **Tables:** `SigninLogs`, `IdentityInfo`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 2](/courses/advanced-kql/02-what-normal-looks-like/) compares people to themselves. This one compares them to their colleagues.

## The situation

Attackers who get into a cloud account like to visit the Azure portal and Azure PowerShell. So you write a rule for that:

```SQL
SigninLogs
| where ResultType == "0" and AppDisplayName in ("Azure Portal", "Microsoft Azure PowerShell")
| summarize SignIns = count(), People = dcount(UserPrincipalName) by AppDisplayName
```

| AppDisplayName | SignIns | People |
| --- | ---: | ---: |
| Azure Portal | 9651 | 74 |
| Microsoft Azure PowerShell | 7371 | 55 |

That's 74 different people, and 73 of them work in IT or Security. Azure PowerShell isn't suspicious. **Azure PowerShell in the hands of someone from Finance is.**

You could exclude IT and Security by hand. Then you'd need another rule for GitHub, which 255 engineers use all day, and somebody would have to keep every list up to date. Nobody will.

The other popular idea is "first time this user opened this app". Here's how many of those there are on each day of the month:

```SQL
SigninLogs
| where ResultType == "0"
| summarize First = min(TimeGenerated) by UserPrincipalName, AppDisplayName
| summarize NewUserAppPairs = count(), People = dcount(UserPrincipalName) by Day = bin(First, 1d)
| order by Day asc
```

| Day | NewUserAppPairs | People |
| --- | ---: | ---: |
| 1 Nov | 4880 | 999 |
| 2 Nov | 3052 | 943 |
| 3 Nov | 12 | 12 |
| 18 Nov | 3 | 1 |

The three on 18 November are the attack, and nothing else is new that day. So in this lab, "new app for this user" finds it on its own. That won't last outside the lab. Nobody at Contoso changes jobs, joins a project or gets a new tool in November. At your company, somebody does every day.

What you want to ask is: this is new for you, but **is it normal for people like you?**

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| Share of peers | You have a sensible group and want to know how common something is inside it | "Does anyone else in Finance use Azure PowerShell?" |
| Surprise, `-log2(share)` | You want to add several rare things up to one score, with rarer things counting for more | Ranking accounts by how strange their whole day was |
| `jaccard_index()` | You want one number for how much two lists overlap | Whose group memberships don't look like their team's? Do two accounts use the same set of apps? |

### When not to use it

- **You don't have groups you trust.** If half of the `Department` values are empty or five years old, you'll be comparing people to strangers. Compare to the whole company, or fix the directory first.
- **The groups are tiny.** In a team of four, everything one person does is "used by 25% of peers". The next section shows where the limit is.
- **Nobody should ever do it.** Signing in to the emergency admin account needs an alert, not a comparison.
- **You already have it.** User and Entity Behavior Analytics (UEBA) in Microsoft Sentinel adds a field called `AppUncommonlyUsedAmongPeers`, with a baseline of 180 days. If you have that turned on, start there. Build your own when you need another peer group, another table, or a score you can explain line by line.

## How it works

Start with the **share**: out of everyone in the group, what part uses this app?

{{< chart >}}
type: 'bar',
data: {"labels": ["Exchange", "Teams", "SharePoint", "M365 Portal", "OneDrive", "SAP Concur", "Workday", "Power BI", "Azure Portal", "PowerShell", "GitHub"], "datasets": [{"label": "Everyone uses it", "data": [100, 100, 100, 100, 100, 100, 100, 100, null, null, null], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"label": "One person out of 114", "data": [null, null, null, null, null, null, null, null, 0.9, 0.9, 0.9], "backgroundColor": "#f47230", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Share of Finance that signed in to each app in November (%)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "Exchange", "1": "Teams", "2": "SharePoint", "3": "M365 Portal", "4": "OneDrive", "5": "SAP Concur", "6": "Workday", "7": "Power BI", "8": "Azure Portal", "9": "PowerShell", "10": "GitHub"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 100 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Share of the 114 people in Finance who signed in to each app in November. Eight apps are at 100%. Azure Portal, Azure PowerShell and GitHub are at 0.9%, which is one person.</p>

One person out of 114 is 0.9%. The last three bars are almost invisible, and that's the finding.

Shares are awkward to combine, though. Is one app at 1% stranger than two apps at 5%? So turn the share into **surprise** with `-log2(share)`. Surprise counts coin flips:

| Share of peers | Surprise | As surprising as |
| ---: | ---: | --- |
| 100% | 0 | Nothing. Everyone does this |
| 50% | 1 | One coin landing on heads |
| 25% | 2 | Two heads in a row |
| 5% | 4.3 | A bit more than four in a row |
| 0.9% | 6.8 | Almost seven in a row |

Now you can add. An app that everybody uses adds 0, so it can't push the score up. Rare apps add a lot.

Adding assumes that the things are independent, like separate coins. Azure Portal and Azure PowerShell aren't: people who use one often use the other. So treat the total as a **ranking**, and don't quote it as a probability.

**The size of the group sets a ceiling.** The rarest thing possible is one person out of the group, so the highest surprise for one app is `log2(members)`. In Finance that's 6.8. In Security, with 19 people, it's 4.2, and one curious person is already more than 5% of the team.

## Build it step by step

### Step 1: Count peers

`IdentityInfo` says who works where. It can hold several rows for each person over time, so take the newest one with `arg_max()`. `lookup` is the small-table join from [module 2](/courses/advanced-kql/02-what-normal-looks-like/).

```SQL
let People = IdentityInfo
    | summarize arg_max(Timestamp, Department) by UserPrincipalName = AccountUpn
    | project UserPrincipalName, Department;
let Use = materialize(
    SigninLogs
    | where ResultType == "0"
    | distinct UserPrincipalName, AppDisplayName
    | lookup kind=inner People on UserPrincipalName);
let Size = Use | summarize Members = dcount(UserPrincipalName) by Department;
Use
| summarize Peers = dcount(UserPrincipalName) by Department, AppDisplayName
| lookup kind=inner Size on Department
| extend PeerShare = round(1.0 * Peers / Members, 3)
| where PeerShare < 0.05
```

| Department | AppDisplayName | Peers | Members | PeerShare |
| --- | --- | ---: | ---: | ---: |
| Finance | Microsoft Azure PowerShell | 1 | 114 | 0.009 |
| Finance | GitHub Enterprise | 1 | 114 | 0.009 |
| Finance | Azure Portal | 1 | 114 | 0.009 |

Eight departments, one query, and no list of "admin apps" anywhere. IT and Security don't show up, because Azure Portal is normal for them. Engineering doesn't show up, because GitHub is normal for them.

Look at the order. `distinct` comes first, so someone who signs in 500 times counts once. You're counting **people**, and one busy person shouldn't make an app look popular.

Real companies won't be this tidy. Expect many more rare pairs, which is why you need the next steps.

### Step 2: Turn it into a score for each person

Now score each person on one quiet day, Saturday 21 November:

```SQL
let People = IdentityInfo
    | summarize arg_max(Timestamp, Department) by UserPrincipalName = AccountUpn
    | project UserPrincipalName, Department;
let Use = materialize(
    SigninLogs
    | where TimeGenerated >= datetime(2026-11-21) and TimeGenerated < datetime(2026-11-22)
    | where ResultType == "0"
    | distinct UserPrincipalName, AppDisplayName
    | lookup kind=inner People on UserPrincipalName);
let Size = Use | summarize Members = dcount(UserPrincipalName) by Department;
let Shares = Use
    | summarize Peers = dcount(UserPrincipalName) by Department, AppDisplayName
    | lookup kind=inner Size on Department
    | extend Surprise = -log2(1.0 * Peers / Members);
Use
| lookup kind=inner Shares on Department, AppDisplayName
| summarize Apps = count(), Total = round(sum(Surprise), 1), Rarest = round(max(Surprise), 1) by UserPrincipalName, Department
| top 3 by Total
```

| UserPrincipalName | Department | Apps | Total | Rarest |
| --- | --- | ---: | ---: | ---: |
| rosa.larson@contoso.com | Finance | 10 | 17.5 | 6.8 |
| felix.drake@contoso.com | Security | 8 | 5.1 | 0.9 |
| priya.keller@contoso.com | Security | 7 | 4.5 | 0.9 |

Rosa Larson is far ahead. The runners-up show you a trap: neither of them used anything strange. On that Saturday the middle person opened six apps, so someone who opens all eight of the usual ones collects eight small surprises. **Totals reward busy people.** Keep only the rare apps before you add them up, and that problem goes away.

### Step 3: Compare whole lists, and see why that's a trap here

`jaccard_index()` takes two lists and returns the size of the overlap divided by the size of both lists together. 1 means identical, 0 means nothing in common. It sounds like the obvious tool: compare each person's apps with their department's usual apps, and look for the lowest number.

It fails on that same Saturday. Rosa scores 0.8, and **679 of 1,000 people look less like their department than the attacker does.** The lowest scores belong to people who opened one app all day. Jaccard punishes a missing app at least as hard as an extra one, and on a quiet day most people are missing something.

Over the full month it behaves: Rosa scores 0.73 and everyone else scores exactly 1. So use `jaccard_index()` when both lists are complete, such as group memberships, assigned roles or installed software. For activity, where "didn't do it today" means nothing, count the rare extras.

<details>
<summary>Show the jaccard_index() query</summary>

"Usual" here means that at least half of the active people in the department used the app:

```SQL
let People = IdentityInfo
    | summarize arg_max(Timestamp, Department) by UserPrincipalName = AccountUpn
    | project UserPrincipalName, Department;
let Use = materialize(
    SigninLogs
    | where TimeGenerated >= datetime(2026-11-21) and TimeGenerated < datetime(2026-11-22)
    | where ResultType == "0"
    | distinct UserPrincipalName, AppDisplayName
    | lookup kind=inner People on UserPrincipalName);
let Size = Use | summarize Members = dcount(UserPrincipalName) by Department;
let Usual = Use
    | summarize Peers = dcount(UserPrincipalName) by Department, AppDisplayName
    | lookup kind=inner Size on Department
    | where 1.0 * Peers / Members >= 0.5
    | summarize UsualApps = make_set(AppDisplayName) by Department;
let Scores = materialize(
    Use
    | summarize MyApps = make_set(AppDisplayName) by UserPrincipalName, Department
    | lookup kind=inner Usual on Department
    | extend Similarity = round(jaccard_index(MyApps, UsualApps), 2));
let Rosa = toscalar(Scores | where UserPrincipalName == "rosa.larson@contoso.com" | project Similarity);
Scores
| summarize People = count(), LessSimilarThanRosa = countif(Similarity < Rosa), Lowest = min(Similarity), Rosa = take_any(Rosa)
```

| People | LessSimilarThanRosa | Lowest | Rosa |
| ---: | ---: | ---: | ---: |
| 1000 | 679 | 0.13 | 0.8 |

</details>

### Step 4: Put "new" and "rare" together

Now combine the two questions. Is it new for this person, and is it rare among their peers **before today**?

```SQL
let Today = datetime(2026-11-18);
let People = IdentityInfo
    | summarize arg_max(Timestamp, Department) by UserPrincipalName = AccountUpn
    | project UserPrincipalName, Department;
let Use = materialize(
    SigninLogs
    | where ResultType == "0" and TimeGenerated < Today + 1d
    | summarize First = min(TimeGenerated) by UserPrincipalName, AppDisplayName
    | lookup kind=inner People on UserPrincipalName);
let Before = Use | where First < Today;
let Size = Before | summarize Members = dcount(UserPrincipalName) by Department;
let Popularity = Before | summarize Peers = dcount(UserPrincipalName) by Department, AppDisplayName;
Use
| where First >= Today
| lookup kind=inner Size on Department
| lookup kind=leftouter Popularity on Department, AppDisplayName
| extend PeerShare = (coalesce(Peers, 0) + 1.0) / (Members + 1.0)
| where PeerShare < 0.05
| summarize NewRareApps = make_set(AppDisplayName), Surprise = round(sum(-log2(PeerShare)), 1) by UserPrincipalName, Department
| where array_length(NewRareApps) >= 2
```

| UserPrincipalName | Department | NewRareApps | Surprise |
| --- | --- | --- | ---: |
| rosa.larson@contoso.com | Finance | Microsoft Azure PowerShell, GitHub Enterprise, Azure Portal | 20.5 |

One row, on the first day, and it reads like a sentence: Rosa opened three apps that nobody else in Finance had ever opened.

Two details carry a lot of weight:

- **The `+ 1.0` on both sides.** Before today, nobody in Finance used these apps, so the share would be 0, and there's no logarithm of 0. Adding one counts the person you're looking at. It also has a handy side effect: in a group of 19 or fewer, one person can never fall below 5%. Small groups drop out without an extra rule.
- **`leftouter` on the second `lookup`.** An app that no peer ever used has no row in `Popularity`. With `inner`, the most suspicious apps of all would vanish without a word. `coalesce(Peers, 0)` then turns the empty value into 0.

Here's what the same logic gives for every day from 2 November, using only what was known before each day:

| Day | New user and app pairs | People | Also rare among peers | People flagged |
| --- | ---: | ---: | ---: | ---: |
| 2 Nov | 3052 | 943 | 0 | 0 |
| 3 Nov | 12 | 12 | 0 | 0 |
| 18 Nov | 3 | 1 | 3 | 1 |
| Every other day | 0 | 0 | 0 | 0 |

2 November is the row to look at. With only one day of history, 943 people did something "new", and the peer check cleared all of them. Every new starter and every returning parent is a small 2 November: their apps are new to them and completely normal for the team.

### Step 5: Find out who it really was

```SQL
SigninLogs
| where UserPrincipalName == "rosa.larson@contoso.com" and ResultType == "0"
| where AppDisplayName in ("Azure Portal", "Microsoft Azure PowerShell", "GitHub Enterprise")
| summarize SignIns = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by AppDisplayName, IPAddress, Location
```

| AppDisplayName | IPAddress | Location | SignIns | First | Last |
| --- | --- | --- | ---: | --- | --- |
| Azure Portal | 198.19.203.77 | NL | 15 | 18 Nov 09:02 | 23 Nov 10:49 |
| Microsoft Azure PowerShell | 198.19.203.77 | NL | 15 | 18 Nov 08:13 | 23 Nov 10:45 |
| GitHub Enterprise | 198.19.203.77 | NL | 15 | 18 Nov 08:19 | 23 Nov 10:27 |

All 45 sign-ins come from one address in the Netherlands. Rosa works in Denver, where those sign-ins fall between one and four in the morning. This is the same address that reads Rosa's mail in [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/). Rosa didn't take up cloud engineering. Somebody else has the account.

## Tune it

- **One app or two?** The rule asks for two rare apps, so an attacker who only opens the Azure portal gets past it. In this lab, asking for one gives the same single person. In a real company it gives you every curious colleague. A good compromise is one rare app if it's on a short list you care about, and two for everything else.
- **5% depends on the group.** In a department of 1,000, 5% is 50 people, and that's hardly rare. For big groups, use a number of peers as well, such as `Peers <= 3`.
- **Choose the group with care.** Department is easy to get. Job title or manager is often better, because "Engineering" can hold both the people who write code and the people who sell it.
- **Someone changes teams.** They keep their old habits and join a new group, so they'll show up. Check for a recent change in `Department` before you call them.
- **A whole team is compromised, or one tool is rolled out to everyone.** If many peers start on the same day, each of them looks rare, since the comparison uses the days before. Count how many people in the department were flagged for the same app. Thirty people is a rollout.

## Take it to production

`EntraIdSignInEvents` needs a Microsoft Entra ID P2 license. If you have `SigninLogs` through Microsoft Sentinel, change the column names. [Module 1](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production) explains why the two tables also hold different sign-ins. `IdentityInfo` in advanced hunting is filled by Microsoft Defender for Identity, or by Microsoft Sentinel and Microsoft Entra ID.

```SQL
let People = IdentityInfo
    | where isnotempty(AccountObjectId) and isnotempty(Department)
    | summarize arg_max(Timestamp, Department) by AccountObjectId
    | project AccountObjectId, Department;
let Use = materialize(
    EntraIdSignInEvents
    | where Timestamp > ago(30d)
    | where ErrorCode == 0 and isnotempty(Application) and isnotempty(AccountObjectId)
    | summarize First = min(Timestamp), arg_max(Timestamp, ReportId, AccountUpn) by AccountObjectId, Application
    | lookup kind=inner People on AccountObjectId);
let Before = Use | where First < ago(1d);
let Size = Before | summarize Members = dcount(AccountObjectId) by Department;
let Popularity = Before | summarize Peers = dcount(AccountObjectId) by Department, Application;
Use
| where First >= ago(1d)
| lookup kind=inner Size on Department
| lookup kind=leftouter Popularity on Department, Application
| extend PeerShare = (coalesce(Peers, 0) + 1.0) / (Members + 1.0)
| where PeerShare < 0.05
| summarize arg_max(Timestamp, ReportId, AccountUpn), NewRareApps = make_set(Application, 20), Surprise = round(sum(-log2(PeerShare)), 1) by AccountObjectId, Department
| where array_length(NewRareApps) >= 2
```

What changed from the lab version:

- `First >= ago(1d)` means only apps that are new in the last day can alert. The other 29 days are the history.
- It joins on `AccountObjectId`. Names change when people marry, and object IDs don't.
- `arg_max(Timestamp, ReportId, AccountUpn)` keeps the time and the report ID from the same sign-in.
- It drops accounts without a department. **That's a blind spot.** Count how many you have before you trust the rule, and give them another one.

Schedule it every 24 hours ([why, and what to do about late events](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)). With 30 days of history, an app that somebody opens every two months looks new each time. Quarter-end in Finance will teach you this.

## Your turn

Your directory is a mess and the only field you trust is `City`. Someone suggests using that as the peer group.

1. Change the step 4 query to group by `City` in place of `Department`. Does it still find Rosa?
2. Explain the result. Look at the peer share of all three apps in Denver.

<details>
<summary>Show the answer</summary>

The query returns nothing. To see why, look at the three apps before the last filters get to them:

```SQL
let Today = datetime(2026-11-18);
let People = IdentityInfo
    | summarize arg_max(Timestamp, City) by UserPrincipalName = AccountUpn
    | project UserPrincipalName, City;
let Use = materialize(
    SigninLogs
    | where ResultType == "0" and TimeGenerated < Today + 1d
    | summarize First = min(TimeGenerated) by UserPrincipalName, AppDisplayName
    | lookup kind=inner People on UserPrincipalName);
let Before = Use | where First < Today;
let Size = Before | summarize Members = dcount(UserPrincipalName) by City;
let Popularity = Before | summarize Peers = dcount(UserPrincipalName) by City, AppDisplayName;
Use
| where First >= Today
| lookup kind=inner Size on City
| lookup kind=leftouter Popularity on City, AppDisplayName
| extend PeerShare = round((coalesce(Peers, 0) + 1.0) / (Members + 1.0), 3)
| project UserPrincipalName, City, AppDisplayName, Peers, Members, PeerShare
| order by PeerShare desc
```

| UserPrincipalName | City | AppDisplayName | Peers | Members | PeerShare |
| --- | --- | --- | ---: | ---: | ---: |
| rosa.larson@contoso.com | Denver | GitHub Enterprise | 127 | 493 | 0.259 |
| rosa.larson@contoso.com | Denver | Azure Portal | 32 | 493 | 0.067 |
| rosa.larson@contoso.com | Denver | Microsoft Azure PowerShell | 23 | 493 | 0.049 |

Denver has engineers and IT staff, so a quarter of the city uses GitHub and 6.7% use the Azure portal. Only Azure PowerShell slips under 5%, and the rule wants two.

The attacker didn't change. The crowd did. **A peer group is only useful if its members do the same work.** City is a fine group for a different question, such as which hours people work or which addresses they come from.

</details>

## Read more

- [jaccard_index()](https://learn.microsoft.com/kusto/query/jaccard-index-function), [log2()](https://learn.microsoft.com/kusto/query/log2-function) and the [lookup operator](https://learn.microsoft.com/kusto/query/lookup-operator) on Microsoft Learn
- [IdentityInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-identityinfo-table) and [EntraIdSignInEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidsigninevents-table) in advanced hunting
- [UEBA reference](https://learn.microsoft.com/azure/sentinel/ueba-reference), for the peer fields that Microsoft Sentinel adds

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/03-compared-to-whom).
