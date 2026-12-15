# VulnScan usability test kit (non-technical participants)

Use this to test VulnScan with people who are **not** IT experts (e.g. small-business
owners, shop staff, family members who run a business). It measures two things your
supervisor asked for:

1. **Is the app easy to use?** Standard System Usability Scale (SUS) questionnaire.
2. **Is the report understood and useful?** Comprehension questions about the report.

Aim for **5-8 participants**. Nielsen's guidance is that about 5 users find most usability
problems; 8+ gives steadier SUS averages. Each session takes about 25 minutes.

---

## 1. Before the session

- Laptop with VulnScan installed. Use **sample data** so no real system is touched and
  every participant sees the same results.
- Print one copy of this sheet per participant, plus a printed **sample PDF report**
  (`tools/make_samples.py` creates `sample-medium-risk.pdf`).
- Do not explain what the app does beyond the scenario below.

**Consent (read out):** "This is a test of the software, not of you. There are no wrong
answers. I'll take notes and time how long things take, but I won't record your name. You
can stop at any time."

**Scenario (read out):** "Imagine you run a small online shop. A friend told you to check
your website's security. You've installed this program to do that."

---

## 2. Tasks (observe and time; don't help unless they are stuck for 2 minutes)

| # | Task (read out) | Success means | Time | Success? | Help needed? |
|---|---|---|---|---|---|
| T1 | "Start a practice check using the **medium-risk** sample." | Picks "Practice with sample data (medium risk)", ticks permission, reaches Start | | Y / N | Y / N |
| T2 | "Answer the questions about your shop the way you think fits." | Completes step 2 without asking what a question means | | Y / N | Y / N |
| T3 | "What grade did your shop get, and is that good or bad?" | Says "C" and "some problems / not great" | | Y / N | Y / N |
| T4 | "What should you fix first?" | Names the top item in the action plan | | Y / N | Y / N |
| T5 | "Who should do that fix, and roughly how long will it take?" | Reads the who/time line correctly | | Y / N | Y / N |
| T6 | "Roughly how much money could these problems cost you in a year?" | Finds the Business case figure | | Y / N | Y / N |
| T7 | "Mark the first problem as fixed." | Ticks "Done" | | Y / N | Y / N |
| T8 | "Save the report as a PDF to send to your IT person." | Saves the PDF | | Y / N | Y / N |
| T9 | "Find out what 'CVE' means." | Opens "What do these words mean" | | Y / N | Y / N |

Note any words the participant reads out loud with hesitation, and anything they click
that doesn't do what they expected.

---

## 3. Report comprehension (give them the printed sample PDF, 5 minutes)

Score 1 for a correct answer, 0 otherwise.

1. What overall grade did the system get?  ______
2. Name one thing the report says to fix this week or sooner.  ______
3. Why does that problem matter to the business? (in their own words)  ______
4. Is the cost of fixing the problems more or less than the money they could save?  ______
5. Which section would you hand to your IT person?  ______
6. Did anything in the report confuse you? (open answer)  ______

---

## 4. System Usability Scale (SUS)

Ask the participant to circle one number per statement:
1 = Strongly disagree, 5 = Strongly agree. (Brooke, 1996, standard wording.)

| # | Statement | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| 1 | I think that I would like to use this system frequently. | | | | | |
| 2 | I found the system unnecessarily complex. | | | | | |
| 3 | I thought the system was easy to use. | | | | | |
| 4 | I think that I would need the support of a technical person to be able to use this system. | | | | | |
| 5 | I found the various functions in this system were well integrated. | | | | | |
| 6 | I thought there was too much inconsistency in this system. | | | | | |
| 7 | I would imagine that most people would learn to use this system very quickly. | | | | | |
| 8 | I found the system very cumbersome to use. | | | | | |
| 9 | I felt very confident using the system. | | | | | |
| 10 | I needed to learn a lot of things before I could get going with this system. | | | | | |

**Scoring:**
- Odd items (1, 3, 5, 7, 9): score - 1
- Even items (2, 4, 6, 8, 10): 5 - score
- SUS = (sum of the 10 adjusted scores) x 2.5, giving 0-100

**Interpreting:** the commonly cited average SUS is **68**. Above 68 is above average;
80+ is excellent (Sauro, 2011; Bangor, Kortum & Miller, 2009).

Two extra questions (1-5) specific to your project:
- "The report helped me understand what to do next."
- "The money estimates helped me decide what to fix first."

---

## 5. Results table for your report

| Participant | Background (job, IT skill 1-5) | Tasks completed (/9) | Comprehension (/5) | SUS | Notes |
|---|---|---|---|---|---|
| P1 | | | | | |
| P2 | | | | | |
| P3 | | | | | |
| P4 | | | | | |
| P5 | | | | | |
| **Average** | | | | | |

Report the **average SUS**, **task success rate**, **average comprehension score**, and the
**top 3 problems** participants had. Then fix the biggest problem and, if time allows,
re-test with 2-3 new people to show improvement (a before/after comparison is strong
evidence in an FYP).

### References
- Brooke, J. (1996). SUS: A "quick and dirty" usability scale. In *Usability Evaluation in
  Industry*. Taylor & Francis.
- Bangor, A., Kortum, P., & Miller, J. (2009). Determining what individual SUS scores
  mean: Adding an adjective rating scale. *Journal of Usability Studies, 4*(3), 114-123.
- Nielsen, J. (2000). Why you only need to test with 5 users. Nielsen Norman Group.
