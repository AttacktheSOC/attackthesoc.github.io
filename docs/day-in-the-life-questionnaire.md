# Attack the SOC — "Day in the Life" Interview Questionnaire

> **Internal reference doc** (stored in `docs/` so Hugo does not publish it to the live site).  
> Copy these prompts into your Google Form or send directly to invited guests.
>
> **How to publish a completed entry:**
> 1. Run `hugo new content day-in-the-life/<role-slug>` (creates `content/day-in-the-life/<role-slug>/index.md`).
> 2. Drop the guest's photo (or a fallback image) into `content/day-in-the-life/<role-slug>/feature.jpg` (or `.png`) for the card grid.
> 3. Fill in `[guest]` and `[guest.socials]` in front matter (leave blank to omit — works cleanly for anonymous contributors too).
> 4. Set `draft = false` when ready to publish.

---

## Contributor Intro (Paste at Top of Form / Email)

Thanks for sharing a look inside your corner of infosec! The goal of this series on **AttacktheSOC.com** is twofold:
1. Help newcomers understand what roles *actually* look like—and give them a concrete way to simulate experience on their own time.
2. Help folks already in the industry discover lateral career pivots they might not have considered.

**Guidelines:**
- No corporate PR speak required—write like you're explaining your job to a friend over coffee.
- Short answers (3–5 sentences) or bullet points are totally fine.
- **OPSEC / Sanitization:** Please strip any employer-sensitive details (client names, internal hostnames, proprietary tools/processes).
- **Anonymity is welcome:** If you'd prefer to stay anonymous (e.g., *"Senior GRC Analyst — FinTech"*), just note that below and leave socials blank.

---

## Section 0: The Role Character Sheet (Quick Stats)

1. **Name / Handle (or Anonymous Alias):**
2. **Job Title & Infosec Domain:** *(e.g., SOC Analyst, GRC, Detection Engineering, DFIR, AppSec, Security Management)*
3. **Org Flavor & Size:** *(e.g., MSSP, Fortune 500 healthcare, 80-person SaaS startup, gov/defense)*
4. **Years in Infosec / Years in This Role:**
5. **The Reality Pie Chart (rough % of your average week, totaling 100%):**
   - Hands-on technical / building / investigating: `___%`
   - Writing, documentation, policies, or evidence gathering: `___%`
   - Meetings, stakeholders, & translating security to non-security teams: `___%`
   - Unplanned fires / interruptions: `___%`
   - Research, learning, & keeping up: `___%`
6. **On-Call / After-Hours Stress Meter (1–5) + 1-line note:**
7. **Optional Fun:** Role D&D Alignment or Spirit Animal *(e.g., Lawful Neutral / Crow collecting shiny logs)*
8. **Optional Photo:** Would you like to include a headshot or avatar for your post? *(If not, I'll pick a fitting image for the card.)*
9. **Optional Short Bio & Socials:** Share a 1–2 sentence bio and any links you'd like featured at the bottom of your interview (LinkedIn, GitHub, Bluesky, X/Twitter, Mastodon, Website/Blog, YouTube, Email — leave blank if you'd rather skip or stay anonymous).

---

## Act 1: Reality vs. Reputation

1. **The Movie Version vs. Tuesday at 10:30 AM:**  
   If Hollywood or a generic job posting described your role, what would it show—and what is *actually* open across your monitors on an average Tuesday morning?

2. **Walk Us Through One Real (Sanitized) Problem:**  
   Skip the generic "I check email, go to standup..." summary. Tell the story of **one memorable thing** that landed on your desk recently—an alert, an audit finding, a risk exception, a broken control, or a leadership fire drill—from the moment it started to how you closed it. What made it messy?

3. **The Unsexy 40%:**  
   Every role has an unglamorous task that eats far more of the week than outsiders expect (chasing asset owners, wrangling spreadsheets, tuning noisy rules, gathering audit screenshots, writing change tickets). What's yours, and how do you stay sane doing it?

---

## Act 2: Under the Hood (How You Think & Operate)

4. **Your "Desert Island" Top 3:**  
   Skip the 20-tool resume dump. If you could only keep **three tools, platforms, or frameworks** to survive your week (could be KQL, Excel, NIST CSF, Burp, a note-taking workflow, or a single browser extension), what are they and *why*?

5. **The Classic Gray-Area Call:**  
   What's a recurring judgment call in your seat that has **no textbook right answer** (e.g., *isolate an executive's laptop now vs. gather more evidence*, *block a product launch vs. accept the risk*, *escalate vs. close as benign*)? How do you reason through it?

6. **Who You Really Spend Time Talking To:**  
   Security doesn't happen in a vacuum. Which non-security teams or adjacent security roles do you collaborate (or butt heads) with most, and what's the #1 human skill that separates someone who struggles in your role from someone who thrives?

---

## Act 3: Breaking the "Need Experience to Get Experience" Catch-22

7. **The Weekend Simulation (The $0 Practice Challenge):**  
   Job descriptions ask for experience newcomers can't get without the title. If someone wanted to **simulate a real piece of your job this weekend** using free tools and a personal laptop, what exact mini-project would you assign them?  
   *(Examples: a SOC analyst might suggest investigating a public PCAP/Sysmon dataset and writing an incident report; a GRC admin might suggest running a mock SOC 2 gap analysis or vendor risk assessment on a fictional startup and drafting a 1-page risk register; a manager might suggest building a mock 90-day security roadmap and budget pitch for a 100-person company.)*

8. **The Portfolio Artifact That Earns an Interview:**  
   If a candidate with **zero official experience** in your title sat across from you, what *one thing* could they show you (a GitHub repo, a mock audit/policy pack, a detection writeup, a home-lab breakdown, a teardown of a public breach) that would immediately prove *"this person actually gets the job"*?

9. **The Rabbit Hole to Skip:**  
   What's a common cert obsession, tool, or study detour beginners sink months into thinking it's required for your role—when you'd much rather they spent that time on something else?

---

## Act 4: Career Maps & Pivots

10. **The Unlikely Cheat Code:**  
    What were you doing before this role (help desk, IT, bartending, teaching, military, another infosec domain)? What skill from your past life turned out to be an unfair advantage here?

11. **Who Would Love This Chair vs. Who Would Hate It:**  
    Be brutally honest. What kind of person gets energized by your day-to-day—and what kind of person would burn out in six months?

12. **The Lateral Map:**  
    - **Pivoting IN:** If someone is already in IT or another security role (say, SOC → GRC, or Dev → AppSec), what's the fastest realistic bridge into your seat?
    - **Pivoting OUT:** After 2–3 years in your role, what are the most natural next moves—both upward and sideways?

---

## Act 5: Lightning Round

13. **Learned It the Hard Way:**  
    What's one mistake or humbling moment early on that permanently leveled up how you do this job?

14. **Your Infosec Career Hot Take:**  
    What widely repeated piece of career advice—or myth about your role—do you completely disagree with?

15. **Worthwhile Resources:**  
    Drop 1–2 genuinely helpful resources (book, free lab, blog, framework, community) you recommend to anyone eyeing your role.
