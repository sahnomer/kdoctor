# exec-format-error: reproduction notes

**EKS (faithful):** build and push a genuine single-arch amd64 image with `make push
REGISTRY=<ecr repo>` (it pushes `faulty-app:0.1.0-amd64`, a plain linux/amd64 manifest, not a
multi-arch index), then `chaosctl inject crashloop-startup --variant exec-format-error --image
<ecr repo>`. Graviton nodes pull it and the kernel refuses to run the x86-64 binary.

**Local k3d lab (same kernel error, different trick):** a genuine amd64 image cannot fail on
Docker Desktop:

* `k3d image import` of an amd64-only image into arm64 nodes does not make it runnable;
  the kubelet then tries to pull `docker.io/library/faulty-app:0.1.0-amd64` and the pod sits
  in `ErrImagePull` / `ImagePullBackOff` (seen in the first live run).
* Pulling it from a local registry would work, but Docker Desktop registers Rosetta and QEMU
  `binfmt_misc` handlers for x86-64 (with the `F` flag, so they work inside every container),
  and the binary then simply runs, emulated.

So `make lab-load-exec-format` builds `faulty-app:0.1.0-amd64-k3d`: an arm64-labelled image
whose `/usr/local/bin/faulty-app` is the amd64 build with its 2-byte ELF `e_machine` field
changed from x86-64 (0x3e) to SPARC V9 (0x2b), an architecture no handler on Docker Desktop
claims. runc's `execve` fails with `ENOEXEC`: the container logs
`exec /usr/local/bin/faulty-app: exec format error`, exits 255 and goes into
CrashLoopBackOff on an arm64 node. That is the same Kubernetes-visible evidence as on EKS.
What differs is the image metadata (`docker manifest inspect` shows arm64), which no
snapshot captures. The plan picks the right tag per lab (`vars.IMAGE` in `plan.yaml`).

```sh
make lab-load-exec-format          # build + import faulty-app:0.1.0-amd64-k3d
chaosctl run crashloop-startup -v exec-format-error -n cl-exec --snapshot-out /tmp/exec --reset
```

Other local clusters: on a Linux arm64 host without `qemu-user-static`, the genuine amd64 image
(`--lab eks`) fails the same way.
