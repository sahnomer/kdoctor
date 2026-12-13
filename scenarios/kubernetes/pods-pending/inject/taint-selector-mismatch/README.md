# taint-selector-mismatch: reproduction notes

The variant needs a node that *is* the GPU pool: labelled `workload=gpu` and tainted
`nvidia.com/gpu=true:NoSchedule`. Without it, every node simply fails the selector and the
scheduler reports a plain `didn't match Pod's node affinity/selector`, which is a different
story (the first live run produced exactly that).

`plan.yaml` declares the precondition as `nodePrep`, so chaosctl does it for you:

* `chaosctl inject|run pods-pending -v taint-selector-mismatch -n <ns>` picks one schedulable
  worker node (the k3d agent; on EKS a worker in the lab node group), adds the label and the
  taint, and records the change in the node annotation `prep.chaos-lab.dev/<ns>`.
* `chaosctl reset pods-pending -n <ns>` (or `run ... --reset`) removes exactly what was
  added; labels that existed before get their old value back, pre-existing taints stay.

Scheduler message seen live on the two-node k3d lab (Kubernetes 1.36, 2026-12-11):

```
0/2 nodes are available: 1 node(s) didn't match Pod's node affinity/selector,
1 node(s) had untolerated taint(s). no new claims to deallocate, preemption: ...
```

Recent Kubernetes versions no longer print the taint itself (`untolerated taint(s)`); older
ones, and the fixture, say `had untolerated taint {nvidia.com/gpu: true}`. Diagnosers should
accept both and read the taint from the Node objects in the snapshot.

The taint is `NoSchedule`, so pods already running on that node are never evicted; new
pods from other namespaces avoid it until reset. Do not leave it injected.
