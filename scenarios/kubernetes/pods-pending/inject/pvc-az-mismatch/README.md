# pvc-az-mismatch: reproduction notes

Matches the fixture's story: StatefulSet `postgres`, claim `data-postgres-0`, and a gp3-style
EBS PersistentVolume (`csi.driver: ebs.csi.aws.com`) whose `nodeAffinity` requires
`topology.ebs.csi.aws.com/zone=${ZONE}` while every node is in another zone.

* **Local k3d:** `ZONE=eu-west-1a`; `plan.yaml` labels every node
  `topology.kubernetes.io/zone=eu-west-1b` and `topology.ebs.csi.aws.com/zone=eu-west-1b`
  (reverted by `chaosctl reset`). No EBS CSI driver is needed: the pod is never scheduled, so
  nothing ever tries to attach the volume.
* **EKS:** `ZONE=eu-west-1c`, a zone the AWS lab (eu-west-1a/1b) has no nodes in. No node prep.

The PV is cluster-scoped; its name includes the namespace (`pvc-data-postgres-0-<ns>`) so
runs in different namespaces never collide, and `chaosctl reset pods-pending -n <ns>` deletes
only that namespace's PV. Reclaim policy is `Retain` so deleting the claim never makes the PV
controller look for the (absent) EBS CSI driver.

Differences from the fixture you will see live: the scheduler message wording depends on the
Kubernetes version (`didn't match PersistentVolume's node affinity` on >= 1.30, `volume node
affinity conflict` before), and there is no `aws.json` (`DescribeVolumes`) or cluster-autoscaler
`NotTriggerScaleUp` event locally.
