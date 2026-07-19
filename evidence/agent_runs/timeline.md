# Investigation Timeline

```mermaid
gantt
    title Investigation Timeline (2025-10-01 to 2025-12-31)
    dateFormat YYYY-MM-DD
    axisFormat %b %d

    section 📊 Dataset
    Log window        :d1, 2025-10-01, 2025-12-31
    First request     :milestone, ms, 2025-10-01, 0d
    Last request      :milestone, me, 2025-12-31, 0d

    section 🎯 Cluster A — distributed automated scraping (disperse
    Activity (92d) :c0, 2025-10-01, 2025-12-31
    First seen        :milestone, m0f, 2025-10-01, 0d
    Last seen         :milestone, m0l, 2025-12-31, 0d

    section 🎯 Cluster B — subnet-coordinated credential abuse (tes
    Activity (61d) :c1, 2025-11-01, 2025-12-31
    First seen        :milestone, m1f, 2025-11-01, 0d
    Last seen         :milestone, m1l, 2025-12-31, 0d

    section 🔥 Peak Volume Days
    57,648 requests    :milestone, p2025-10-01, 2025-10-01, 0d
    57,648 requests    :milestone, p2025-10-02, 2025-10-02, 0d
    57,648 requests    :milestone, p2025-10-03, 2025-10-03, 0d

```

Question: Determine whether the IDOR vulnerability on the billing endpoint was

Refinement iterations: 2