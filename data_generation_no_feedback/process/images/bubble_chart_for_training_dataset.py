import matplotlib.pyplot as plt

stage_paths = [
    "S0→S7",
    "S0→S1→S7",
    "S0→S1→S2→S7",
    "S0→S1→S2→S3→S7",
    "S0→...→S4→S7",
    "S0→...→S5→S7",
    "S0→...→S6"
]

num_stages = [2, 3, 4, 5, 6, 7, 7]
obs_variants = [3, 6, 18, 36, 72, 144, 288]
total_count = [253463, 73864, 79295, 21273, 7050, 3074, 1784]
percent = [57.6, 16.8, 18.0, 4.8, 1.6, 0.7, 0.4]

bubble_size = [c / 200 for c in total_count]

plt.figure(figsize=(8,7))

plt.scatter(
    num_stages,
    obs_variants,
    s=bubble_size,
    alpha=0.6,
    edgecolors='black'
)

# Label each bubble
for x, y, label, pct in zip(num_stages, obs_variants, stage_paths, percent):
    plt.text(
        x + 0.05,
        y,
        f"{label}\n({pct}%)",
        fontsize=9
    )

plt.xlabel("Number of Stages", fontsize=12)
plt.ylabel("Observation Variants", fontsize=12)

plt.xticks([2,3,4,5,6,7, 8])

plt.grid(True, linestyle='-', alpha=0.5)

plt.tight_layout()
plt.savefig("dataset_bubble_chart.png", dpi=300)
plt.show()