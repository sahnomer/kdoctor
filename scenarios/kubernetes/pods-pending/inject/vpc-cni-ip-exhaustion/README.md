# vpc-cni-ip-exhaustion: reproduction notes (EKS only)

`scenario.yaml` marks this variant `live_inject: eks-only`: chaosctl refuses to inject it on a
local lab (override with `--force`), and `scripts/live-regression.sh` skips it.
k3d uses flannel with host-local IPAM, not the AWS VPC CNI. Exhausting a flannel node's /24
would need ~250 pods per node (k3s caps a node at 110, so the scheduler stops first with
`Too many pods`), and the error would be host-local's `no IP addresses available in range set`,
not the VPC CNI's `failed to assign an IP address to container`. So this variant only
reproduces on EKS (`lab/aws`).
Two ways to make IP assignment, not scheduling, the bottleneck:

1. **maxPods above the ENI limit**: give a node group `maxPods: 110` (kubelet `--max-pods`) on an
   instance type whose ENI/IP limit is far lower (e.g. t4g.medium supports 17 pods without prefix
   delegation). The scheduler happily places pods; the CNI runs out of IPs on the node.
2. **Tiny subnets**: put the `batch` node group in /27 or /28 subnets; with the default
   `WARM_ENI_TARGET=1` each node reserves a whole ENI's worth of IPs and the subnet drains fast.

Then: `chaosctl inject pods-pending --variant vpc-cni-ip-exhaustion` and watch
`kubectl get events --field-selector reason=FailedCreatePodSandBox`.
Clean up with `chaosctl reset pods-pending`; 120 replicas is deliberate, don't leave it running.
