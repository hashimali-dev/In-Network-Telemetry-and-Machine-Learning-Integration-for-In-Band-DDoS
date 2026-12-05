import json, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt; import numpy as np
m=json.load(open("build/v2/results_cic/cic_metrics.json"))
cm=np.array(m["multiclass"]["confusion"]); names=m["classes"]
cmn=cm/cm.sum(1,keepdims=True)
fig,ax=plt.subplots(figsize=(5.6,5.0),dpi=150)
im=ax.imshow(cmn,cmap="Blues",vmin=0,vmax=1)
ax.set_xticks(range(len(names)),names,rotation=45,ha="right",fontsize=9)
ax.set_yticks(range(len(names)),names,fontsize=9)
for i in range(len(names)):
    for j in range(len(names)):
        ax.text(j,i,f"{cm[i][j]}",ha="center",va="center",fontsize=7.5,
                color="white" if cmn[i][j]>0.5 else "black")
ax.set_xlabel("Predicted"); ax.set_ylabel("True")
ax.set_title(f"CICDDoS2019 flow benchmark — attack type (acc {m['multiclass']['accuracy']:.2f})",fontsize=11)
for s in ("top","right"): ax.spines[s].set_visible(False)
fig.tight_layout(); fig.savefig("build/v2/figures/fig_cic_confusion.png",bbox_inches="tight"); print("ok")
