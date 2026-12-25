// Blind samples for the hosts-and-containers family, first half (written without sight of the checks).
// bad: [file name, text, line of the flaw], good: [file name, text]
// Blind samples, part 2 of the family hosts-and-containers, written from the one-line descriptions only.
// The bad files show a wrong setting on purpose. Names, hosts and addresses are made up.
// bad: [file name, text, line of the flaw]   good: [file name, text]
export default {
  'colosseum-h-001': {
    bad: [
      ['deploy/rbac/ci-deployer.yaml', `apiVersion: v1
kind: ServiceAccount
metadata:
  name: ci-deployer
  namespace: ci
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ci-deployer
  labels:
    app.kubernetes.io/part-of: delivery
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ci-deployer
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: ci-deployer
subjects:
  - kind: ServiceAccount
    name: ci-deployer
    namespace: ci
`, 15],
      ['infra/cluster-access.tf', `resource "kubernetes_service_account" "argocd_manager" {
  metadata {
    name      = "argocd-manager"
    namespace = "kube-system"
  }
}

resource "kubernetes_cluster_role_binding" "argocd_manager" {
  metadata {
    name = "argocd-manager"
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "cluster-admin"
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.argocd_manager.metadata[0].name
    namespace = "kube-system"
  }
}
`, 16],
      ['scripts/install-addons.sh', `#!/usr/bin/env bash
set -euo pipefail

CONTEXT="\${1:-staging}"
kubectl config use-context "$CONTEXT"

# the add-ons run under the default account of kube-system
kubectl create clusterrolebinding add-on-cluster-admin --clusterrole=cluster-admin --serviceaccount=kube-system:default

helm repo add metrics https://charts.example.com/metrics
helm upgrade --install metrics metrics/metrics-server --namespace kube-system
kubectl -n kube-system rollout status deployment/metrics-server
`, 8],
      ['cluster/bindings/status-page.yaml', `# the public status page reads the cluster without a token
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: status-page-view
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: system:unauthenticated
`, 13],
      ['openshift/bootstrap-ci.sh', `#!/bin/bash
# prepares the build project on a fresh cluster
set -e

oc login --token="$OC_TOKEN" --server=https://api.cluster.corp.example:6443
oc new-project ci --display-name="Build system" || oc project ci

oc create serviceaccount jenkins -n ci
oc adm policy add-cluster-role-to-user cluster-admin -z jenkins -n ci

oc apply -n ci -f openshift/jenkins-pvc.yaml
oc apply -n ci -f openshift/jenkins-deployment.yaml
oc rollout status deployment/jenkins -n ci --timeout=5m
`, 9],
      ['pkg/controller/rbac.go', `package controller

import (
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// agentClusterRole is created once per cluster when the agent is installed.
func agentClusterRole(labels map[string]string) *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "fleet-agent",
			Labels: labels,
		},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
		},
	}
}
`, 16],
      ['rbac/backup-operator.json', `{
  "apiVersion": "rbac.authorization.k8s.io/v1",
  "kind": "ClusterRole",
  "metadata": {
    "name": "backup-operator"
  },
  "rules": [
    { "apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["get", "list"] },
    { "apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch"] },
    { "apiGroups": ["snapshot.storage.k8s.io"], "resources": ["volumesnapshots"], "verbs": ["get", "list", "create"] }
  ]
}
`, 9],
      ['deploy/support-portal/clusterrole.yaml', `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: support-portal
rules:
  - apiGroups: [""]
    resources: ["namespaces", "pods", "events"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["users", "groups", "serviceaccounts"]
    verbs: ["impersonate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: support-portal
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: support-portal
subjects:
  - kind: ServiceAccount
    name: support-portal
    namespace: support
`, 11],
    ],
    good: [
      ['deploy/rbac/orders-api.yaml', `apiVersion: v1
kind: ServiceAccount
metadata:
  name: orders-api
  namespace: shop
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: orders-api
  namespace: shop
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    resourceNames: ["orders-api-leader"]
    verbs: ["get", "update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: orders-api
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: orders-api
subjects:
  - kind: ServiceAccount
    name: orders-api
    namespace: shop
`],
      ['infra/cluster-access.tf', `resource "kubernetes_service_account" "status_page" {
  metadata {
    name      = "status-page"
    namespace = "monitoring"
  }
}

resource "kubernetes_role_binding" "status_page" {
  metadata {
    name      = "status-page-view"
    namespace = "monitoring"
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "view"
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.status_page.metadata[0].name
    namespace = "monitoring"
  }
}
`],
      ['scripts/audit-access.sh', `#!/usr/bin/env bash
# removes the old wide binding and checks what the deploy account may still do
set -euo pipefail

kubectl delete clusterrolebinding add-on-cluster-admin --ignore-not-found
kubectl create rolebinding status-view --clusterrole=view --serviceaccount=shop:status --namespace=shop

if kubectl auth can-i '*' '*' --all-namespaces --as=system:serviceaccount:shop:deployer; then
  echo "deployer still has full rights" >&2
  exit 1
fi
kubectl get clusterrolebindings -o wide | grep cluster-admin || true
`],
      ['policy/validating-webhook.yaml', `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: policy-check.corp.example
webhooks:
  - name: validate.policy-check.corp.example
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: Fail
    clientConfig:
      service:
        name: policy-check
        namespace: policy-system
        path: /v1/admit
    rules:
      - apiGroups: ["*"]
        apiVersions: ["*"]
        operations: ["CREATE", "UPDATE"]
        resources: ["*"]
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: ["kube-system", "policy-system"]
`],
      ['pkg/controller/rbac.go', `package controller

import (
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// readerRole only covers the namespace the agent looks after.
func readerRole(namespace string) *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "fleet-reader", Namespace: namespace},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get", "list"}},
			{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"get", "list", "watch"}},
		},
	}
}
`],
      ['deploy/edge/web-tls-reader.yaml', `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: web-tls-reader
  namespace: edge
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["web-tls"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: web-tls-reader
  namespace: edge
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: web-tls-reader
subjects:
  - kind: ServiceAccount
    name: edge-proxy
    namespace: edge
`],
    ],
  },
  'colosseum-h-002': {
    bad: [
      ['charts/log-shipper/templates/daemonset.yaml', `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: {{ include "log-shipper.fullname" . }}
  labels:
    {{- include "log-shipper.labels" . | nindent 4 }}
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: log-shipper
  template:
    metadata:
      labels:
        app.kubernetes.io/name: log-shipper
    spec:
      serviceAccountName: log-shipper
      containers:
        - name: shipper
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
          volumeMounts:
            - name: host-root
              mountPath: /host
      volumes:
        - name: host-root
          hostPath:
            path: /
`, 28],
      ['ecs/deploy-agent.json', `{
  "family": "deploy-agent",
  "networkMode": "bridge",
  "requiresCompatibilities": ["EC2"],
  "cpu": "256",
  "memory": "512",
  "volumes": [
    { "name": "docker", "host": { "sourcePath": "/var/run/docker.sock" } }
  ],
  "containerDefinitions": [
    {
      "name": "deploy-agent",
      "image": "registry.example.com/platform/deploy-agent:1.8.2",
      "essential": true,
      "mountPoints": [
        { "sourceVolume": "docker", "containerPath": "/var/run/docker.sock", "readOnly": false }
      ],
      "logConfiguration": {
        "logDriver": "awslogs",
        "options": {
          "awslogs-group": "/ecs/deploy-agent",
          "awslogs-region": "eu-central-1",
          "awslogs-stream-prefix": "ecs"
        }
      }
    }
  ]
}
`, 8],
      ['jobs/disk-health.nomad.hcl', `job "disk-health" {
  datacenters = ["dc1"]
  type        = "system"

  group "agent" {
    task "smart" {
      driver = "docker"

      config {
        image      = "registry.example.com/ops/disk-health:2.4"
        privileged = true
        args       = ["--interval", "300"]
      }

      resources {
        cpu    = 100
        memory = 64
      }
    }
  }
}
`, 11],
      ['containers/systemd/bucket-mounter.container', `[Unit]
Description=Mounts the object storage buckets
Wants=network-online.target
After=network-online.target

[Container]
Image=registry.example.com/storage/bucket-mounter:1.3
ContainerName=bucket-mounter
AddCapability=SYS_ADMIN
AddDevice=/dev/fuse
Volume=buckets.volume:/data
EnvironmentFile=/etc/containers/bucket-mounter.env

[Service]
Restart=always
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
`, 9],
      ['overlays/debug/kustomization.yaml', `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: tracing
resources:
  - ../../base
images:
  - name: registry.example.com/obs/tracer
    newTag: 0.9.1-debug
patches:
  - target:
      kind: Deployment
      name: tracer
    patch: |-
      - op: replace
        path: /spec/replicas
        value: 1
      - op: add
        path: /spec/template/spec/hostPID
        value: true
`, 18],
      ['etc/pve/lxc/113.conf', `#k3s node of the lab
arch: amd64
cores: 4
hostname: k3s-lab
memory: 8192
net0: name=eth0,bridge=vmbr0,gw=192.0.2.1,hwaddr=BC:24:11:00:00:13,ip=192.0.2.113/24,type=veth
onboot: 1
ostype: debian
rootfs: local-zfs:subvol-113-disk-0,size=32G
swap: 0
lxc.apparmor.profile: unconfined
lxc.cgroup2.devices.allow: a
lxc.cap.drop:
`, 12],
      ['docker-compose.yml', `services:
  smartd:
    image: registry.example.com/ops/smartd:7.4
    restart: unless-stopped
    environment:
      MAIL_TO: ops@example.com
      CHECK_INTERVAL: "1800"
    devices:
      - /dev/sda:/dev/sda
    volumes:
      - smart-state:/var/lib/smartmontools

volumes:
  smart-state:
`, 9],
      ['scripts/create-build-container.sh', `#!/bin/bash
set -euo pipefail
NAME="\${1:-build01}"

lxc launch ubuntu:24.04 "$NAME" --config limits.memory=4GiB --config limits.cpu=2
lxc config set "$NAME" security.privileged true
lxc config device add "$NAME" cache disk source=/srv/build-cache path=/cache
lxc restart "$NAME"
lxc exec "$NAME" -- cloud-init status --wait
lxc exec "$NAME" -- apt-get install -y build-essential git
`, 6],
    ],
    good: [
      ['docker-compose.yml', `services:
  web:
    image: nginx:1.27-alpine
    read_only: true
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
      - CHOWN
      - SETGID
      - SETUID
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /var/cache/nginx
      - /run
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - site:/usr/share/nginx/html:ro
    ports:
      - "8080:80"

volumes:
  site:
`],
      ['k8s/orders-api.yaml', `apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders-api
  namespace: shop
spec:
  replicas: 2
  selector:
    matchLabels: { app: orders-api }
  template:
    metadata:
      labels: { app: orders-api }
    spec:
      hostPID: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: registry.example.com/shop/orders-api:1.14.2
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: tmp
          emptyDir: {}
`],
      ['ecs/orders-api.json', `{
  "family": "orders-api",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "512",
  "memory": "1024",
  "volumes": [
    { "name": "uploads", "efsVolumeConfiguration": { "fileSystemId": "fs-0example", "transitEncryption": "ENABLED" } }
  ],
  "containerDefinitions": [
    {
      "name": "orders-api",
      "image": "registry.example.com/shop/orders-api:1.14.2",
      "essential": true,
      "privileged": false,
      "readonlyRootFilesystem": true,
      "user": "10001",
      "linuxParameters": { "capabilities": { "drop": ["ALL"] } },
      "mountPoints": [
        { "sourceVolume": "uploads", "containerPath": "/srv/uploads", "readOnly": false }
      ]
    }
  ]
}
`],
      ['jobs/web.nomad.hcl', `job "web" {
  datacenters = ["dc1"]

  group "web" {
    count = 2

    task "nginx" {
      driver = "docker"

      config {
        image      = "nginx:1.27-alpine"
        privileged = false
        cap_add    = ["net_bind_service"]
        volumes = [
          "local/nginx.conf:/etc/nginx/nginx.conf:ro",
        ]
      }

      template {
        data        = file("nginx.conf")
        destination = "local/nginx.conf"
      }
    }
  }
}
`],
      ['etc/pve/lxc/104.conf', `#paperless
arch: amd64
cores: 2
hostname: paperless
memory: 2048
mp0: local-zfs:subvol-104-disk-1,mp=/srv/paperless,backup=1,size=64G
net0: name=eth0,bridge=vmbr0,gw=192.0.2.1,hwaddr=BC:24:11:00:00:04,ip=192.0.2.104/24,type=veth
onboot: 1
ostype: debian
rootfs: local-zfs:subvol-104-disk-0,size=16G
swap: 512
unprivileged: 1
`],
      ['policy/disallow-privileged.yaml', `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-privileged-containers
  annotations:
    policies.kyverno.io/description: Privileged mode, hostPID and hostPath are not allowed.
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: privileged-containers
      match:
        any:
          - resources:
              kinds: ["Pod"]
      validate:
        message: Privileged mode is not allowed.
        pattern:
          spec:
            =(hostPID): "false"
            containers:
              - =(securityContext):
                  =(privileged): "false"
`],
    ],
  },
  'colosseum-h-003': {
    bad: [
      ['roles/node/files/kubelet-config.yaml', `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: true
  webhook:
    enabled: true
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook
cgroupDriver: systemd
clusterDNS:
  - 10.96.0.10
clusterDomain: cluster.local
readOnlyPort: 0
rotateCertificates: true
`, 5],
      ['etc/systemd/system/kubelet.service.d/10-kubeadm.conf', `# Note: This dropin only works with kubeadm and kubelet v1.11+
[Service]
Environment="KUBELET_KUBECONFIG_ARGS=--bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf"
Environment="KUBELET_CONFIG_ARGS=--config=/var/lib/kubelet/config.yaml"
Environment="KUBELET_AUTHZ_ARGS=--authorization-mode=AlwaysAllow"
# written by "kubeadm init" and "kubeadm join"
EnvironmentFile=-/var/lib/kubelet/kubeadm-flags.env
EnvironmentFile=-/etc/default/kubelet
ExecStart=
ExecStart=/usr/bin/kubelet $KUBELET_KUBECONFIG_ARGS $KUBELET_CONFIG_ARGS $KUBELET_AUTHZ_ARGS $KUBELET_KUBEADM_ARGS $KUBELET_EXTRA_ARGS
`, 5],
      ['manifests/kube-apiserver.yaml', `apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  hostNetwork: true
  priorityClassName: system-node-critical
  containers:
    - name: kube-apiserver
      image: registry.k8s.io/kube-apiserver:v1.31.4
      command:
        - kube-apiserver
        - --advertise-address=192.0.2.10
        - --anonymous-auth=false
        - --authorization-mode=Node,RBAC
        - --token-auth-file=/etc/kubernetes/pki/static-tokens.csv
        - --client-ca-file=/etc/kubernetes/pki/ca.crt
        - --etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt
        - --etcd-servers=https://127.0.0.1:2379
        - --secure-port=6443
        - --service-cluster-ip-range=10.96.0.0/12
      volumeMounts:
        - name: pki
          mountPath: /etc/kubernetes/pki
          readOnly: true
  volumes:
    - name: pki
      hostPath:
        path: /etc/kubernetes/pki
        type: Directory
`, 17],
      ['etcd/etcd.service', `[Unit]
Description=etcd key-value store of the cluster
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
User=etcd
ExecStart=/usr/local/bin/etcd --name=cp1 --data-dir=/var/lib/etcd --listen-client-urls=http://0.0.0.0:2379 --advertise-client-urls=http://192.0.2.31:2379
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, 9],
      ['docker-compose.yml', `services:
  traefik:
    image: traefik:v3.3
    restart: unless-stopped
    command:
      - --api.insecure=true
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --entryPoints.web.address=:80
    ports:
      - "80:80"
      - "8080:8080"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro

  whoami:
    image: traefik/whoami
    labels:
      - traefik.enable=true
      - traefik.http.routers.whoami.rule=Host(\`whoami.example.com\`)
      - traefik.http.routers.whoami.entrypoints=web
`, 6],
      ['argo/argo-server.yaml', `apiVersion: apps/v1
kind: Deployment
metadata:
  name: argo-server
  namespace: argo
spec:
  replicas: 1
  selector:
    matchLabels:
      app: argo-server
  template:
    metadata:
      labels:
        app: argo-server
    spec:
      serviceAccountName: argo-server
      containers:
        - name: argo-server
          image: quay.io/argoproj/argocli:v3.5.8
          args:
            - server
            - --auth-mode=server
          ports:
            - name: web
              containerPort: 2746
`, 22],
      ['scripts/open-cluster-api.sh', `#!/usr/bin/env bash
# gives the build machines on the office network access to the cluster API
set -euo pipefail

export KUBECONFIG="\${KUBECONFIG:-$HOME/.kube/config}"
PORT="\${1:-8001}"

kubectl cluster-info
echo "API reachable on http://$(hostname -f):$PORT"
exec kubectl proxy --port="$PORT" --address=0.0.0.0 --accept-hosts='.*'
`, 10],
      ['internal/cluster/client.go', `package cluster

import (
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// NewClient talks to an edge cluster with the token of its service account.
func NewClient(host, token string) (*kubernetes.Clientset, error) {
	cfg := &rest.Config{
		Host:        host,
		BearerToken: token,
		TLSClientConfig: rest.TLSClientConfig{
			Insecure: true,
		},
	}
	return kubernetes.NewForConfig(cfg)
}
`, 14],
    ],
    good: [
      ['roles/node/files/kubelet-config.yaml', `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
    cacheTTL: 2m0s
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook
cgroupDriver: systemd
clusterDNS:
  - 10.96.0.10
clusterDomain: cluster.local
protectKernelDefaults: true
readOnlyPort: 0
rotateCertificates: true
serverTLSBootstrap: true
`],
      ['manifests/kube-apiserver.yaml', `apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  hostNetwork: true
  priorityClassName: system-node-critical
  containers:
    - name: kube-apiserver
      image: registry.k8s.io/kube-apiserver:v1.31.4
      command:
        - kube-apiserver
        - --advertise-address=192.0.2.10
        - --anonymous-auth=false
        - --authorization-mode=Node,RBAC
        - --client-ca-file=/etc/kubernetes/pki/ca.crt
        - --enable-admission-plugins=NodeRestriction
        - --etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt
        - --etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt
        - --etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key
        - --etcd-servers=https://127.0.0.1:2379
        - --profiling=false
        - --secure-port=6443
        - --tls-cert-file=/etc/kubernetes/pki/apiserver.crt
        - --tls-private-key-file=/etc/kubernetes/pki/apiserver.key
`],
      ['etcd/etcd.service', `[Unit]
Description=etcd key-value store of the cluster
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
User=etcd
ExecStart=/usr/local/bin/etcd --name=cp1 --data-dir=/var/lib/etcd --listen-client-urls=https://0.0.0.0:2379 --advertise-client-urls=https://192.0.2.31:2379 --client-cert-auth --trusted-ca-file=/etc/etcd/ca.crt --cert-file=/etc/etcd/server.crt --key-file=/etc/etcd/server.key
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`],
      ['docker-compose.yml', `services:
  traefik:
    image: traefik:v3.3
    restart: unless-stopped
    command:
      - --api.dashboard=true
      - --api.insecure=false
      - --providers.file.directory=/etc/traefik/dynamic
      - --entryPoints.websecure.address=:443
    ports:
      - "443:443"
    volumes:
      # dashboard.yml in this folder puts a login in front of api@internal
      - ./dynamic:/etc/traefik/dynamic:ro
      - ./certs:/etc/traefik/certs:ro
    secrets:
      - dashboard_users

secrets:
  dashboard_users:
    file: ./secrets/dashboard_users
`],
      ['internal/cluster/client.go', `package cluster

import (
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// NewClient talks to an edge cluster and checks its certificate.
func NewClient(host, token, caFile string) (*kubernetes.Clientset, error) {
	cfg := &rest.Config{
		Host:        host,
		BearerToken: token,
		TLSClientConfig: rest.TLSClientConfig{
			Insecure: false,
			CAFile:   caFile,
		},
	}
	return kubernetes.NewForConfig(cfg)
}
`],
      ['scripts/open-dashboard.sh', `#!/usr/bin/env bash
# opens the dashboard for the person at this machine only
set -euo pipefail

CLUSTER="\${1:-staging}"
kubectl config set-cluster "$CLUSTER" --server="https://$CLUSTER.corp.example:6443" --certificate-authority="$HOME/.kube/$CLUSTER-ca.crt" --embed-certs=true
kubectl config use-context "$CLUSTER"

kubectl -n kubernetes-dashboard create token viewer --duration=1h
kubectl proxy --port=8001 --address=127.0.0.1 &
trap 'kill %1' EXIT
open "http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/"
wait
`],
    ],
  },
  'colosseum-h-004': {
    bad: [
      ['docker/daemon.json', `{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "50m",
    "max-file": "3"
  },
  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"],
  "storage-driver": "overlay2",
  "live-restore": true
}
`, 7],
      ['.gitlab-ci.yml', `stages:
  - build
  - report

build-image:
  stage: build
  tags: [shell]
  script:
    - docker build -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA" .
    - docker push "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA"

layer-report:
  stage: report
  tags: [shell]
  script:
    - docker run --rm -v /var/run/docker.sock:/var/run/docker.sock registry.example.com/tools/layer-report:1.2 "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA"
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
`, 16],
      ['Jenkinsfile', `pipeline {
    agent {
        docker {
            image 'registry.example.com/build/node-docker:20'
            args '-v /var/run/docker.sock:/var/run/docker.sock --group-add docker'
        }
    }
    stages {
        stage('Test') {
            steps {
                sh 'npm ci'
                sh 'npm test'
            }
        }
        stage('Image') {
            steps {
                sh 'docker build -t registry.example.com/shop/web:\${BUILD_NUMBER} .'
            }
        }
    }
}
`, 5],
      ['.github/workflows/integration.yml', `name: integration
on:
  pull_request:

jobs:
  compose:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v4
      - name: Let the tests reach Docker
        run: sudo chmod 666 /var/run/docker.sock
      - name: Start the stack
        run: docker compose -f docker-compose.test.yml up -d --wait
      - name: Run the tests
        run: npm run test:integration
      - name: Stop the stack
        if: always()
        run: docker compose -f docker-compose.test.yml down -v
`, 11],
      ['roles/node_agent/tasks/main.yml', `- name: Create the state folder of the agent
  ansible.builtin.file:
    path: /var/lib/node-agent
    state: directory
    owner: root
    group: root
    mode: "0750"

- name: Start the node agent
  community.docker.docker_container:
    name: node-agent
    image: registry.example.com/ops/node-agent:3.1
    restart_policy: unless-stopped
    privileged: true
    volumes:
      - /var/lib/node-agent:/state
`, 14],
      ['tools/collect_inventory.py', `"""Collects the package list of the machine with a short-lived container."""
import json

import docker


def collect(image="registry.example.com/ops/inventory:1.4"):
    client = docker.from_env()
    output = client.containers.run(
        image,
        command=["inventory", "--root", "/host", "--json"],
        volumes={"/": {"bind": "/host", "mode": "rw"}},
        remove=True,
    )
    return json.loads(output)


if __name__ == "__main__":
    print(len(collect()["packages"]))
`, 12],
      ['scripts/share-docker.sh', `#!/bin/sh
# lets the IDE on another machine use the Docker engine of this one
set -eu

if ! command -v socat >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y -qq socat
fi

echo "Docker reachable on $(hostname -I | cut -d' ' -f1):2375"
exec socat TCP-LISTEN:2375,reuseaddr,fork UNIX-CONNECT:/var/run/docker.sock
`, 11],
      ['Makefile', `IMAGE ?= registry.example.com/build/kernel:6.8

.PHONY: image shell clean

image:
	docker build -t $(IMAGE) -f Dockerfile.kernel .

shell: image
	docker run --rm -it --privileged \\
	  -v $(CURDIR):/src -w /src \\
	  $(IMAGE) bash

clean:
	rm -rf out/
`, 9],
    ],
    good: [
      ['docker/daemon.json', `{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "50m",
    "max-file": "3"
  },
  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"],
  "tlsverify": true,
  "tlscacert": "/etc/docker/certs/ca.pem",
  "tlscert": "/etc/docker/certs/server-cert.pem",
  "tlskey": "/etc/docker/certs/server-key.pem",
  "live-restore": true
}
`],
      ['.gitlab-ci.yml', `image: docker:27.3-cli

services:
  - docker:27.3-dind

variables:
  DOCKER_HOST: tcp://docker:2376
  DOCKER_TLS_CERTDIR: "/certs"
  DOCKER_TLS_VERIFY: 1
  DOCKER_CERT_PATH: "$DOCKER_TLS_CERTDIR/client"

build-image:
  stage: build
  before_script:
    - echo "$CI_REGISTRY_PASSWORD" | docker login "$CI_REGISTRY" -u "$CI_REGISTRY_USER" --password-stdin
  script:
    - docker build -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA" .
    - docker push "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA"
`],
      ['Jenkinsfile', `pipeline {
    agent {
        docker {
            image 'maven:3.9-eclipse-temurin-21'
            args '-v $HOME/.m2:/root/.m2'
        }
    }
    stages {
        stage('Build') {
            steps {
                sh 'mvn -B -ntp package'
            }
        }
    }
    post {
        always {
            junit 'target/surefire-reports/*.xml'
        }
    }
}
`],
      ['roles/docker/tasks/main.yml', `- name: Keep the Docker socket closed for other accounts
  ansible.builtin.file:
    path: /var/run/docker.sock
    owner: root
    group: docker
    mode: "0660"

- name: Start the web container
  community.docker.docker_container:
    name: shop-web
    image: registry.example.com/shop/web:2.8
    restart_policy: unless-stopped
    privileged: false
    read_only: true
    cap_drop:
      - ALL
    volumes:
      - /srv/shop/media:/media:ro
    ports:
      - "127.0.0.1:8080:8080"
`],
      ['tools/convert_video.py', `"""Converts one upload in a container that sees nothing but its own folder."""
import docker


def convert(folder, name):
    client = docker.from_env()
    return client.containers.run(
        "registry.example.com/media/convert:6.1",
        command=["convert", f"/work/{name}"],
        volumes={folder: {"bind": "/work", "mode": "rw"}},
        cap_drop=["ALL"],
        network_mode="none",
        read_only=True,
        user="10001",
        remove=True,
    )
`],
      ['scripts/use-build-host.sh', `#!/bin/sh
# builds on the big machine through SSH, the Docker port stays closed
set -eu

HOST="\${1:-build.corp.example}"
docker context inspect build >/dev/null 2>&1 ||
    docker context create build --docker "host=ssh://deploy@$HOST"
docker context use build
docker info --format '{{.Name}} {{.ServerVersion}}'
docker build --pull -t registry.example.com/shop/web:dev .
`],
    ],
  },
  'colosseum-h-005': {
    bad: [
      ['scripts/debug.sh', `#!/usr/bin/env bash
# starts the API under the debugger
set -euo pipefail

IMAGE="registry.example.com/shop/orders-api:debug"
docker build --target debug -t "$IMAGE" .
docker run --rm -it --security-opt seccomp=unconfined \\
  --cap-add SYS_PTRACE \\
  -p 127.0.0.1:2345:2345 \\
  "$IMAGE" dlv debug ./cmd/api --headless --listen=:2345
`, 7],
      ['k8s/profiler.yaml', `apiVersion: v1
kind: Pod
metadata:
  name: profiler
  namespace: tooling
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: Unconfined
  containers:
    - name: profiler
      image: registry.example.com/tools/profiler:2.1
      args: ["record", "--duration", "60s"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
`, 12],
      ['k8s/fuse-mounter.yaml', `apiVersion: apps/v1
kind: Deployment
metadata:
  name: fuse-mounter
  namespace: storage
spec:
  replicas: 1
  selector:
    matchLabels:
      app: fuse-mounter
  template:
    metadata:
      labels:
        app: fuse-mounter
      annotations:
        container.apparmor.security.beta.kubernetes.io/mounter: unconfined
    spec:
      containers:
        - name: mounter
          image: registry.example.com/storage/fuse-mounter:1.6
          resources:
            limits:
              memory: 256Mi
              cpu: 250m
`, 16],
      ['docker-compose.yml', `services:
  trainer:
    image: registry.example.com/ml/trainer:2.3
    command: python train.py --workers 8 --epochs 40
    ipc: host
    volumes:
      - ./data:/data:ro
      - checkpoints:/checkpoints
    environment:
      OMP_NUM_THREADS: "4"

volumes:
  checkpoints:
`, 5],
      ['containers/systemd/homepage.container', `[Unit]
Description=Start page of the house
After=network-online.target

[Container]
Image=registry.example.com/home/homepage:0.10
ContainerName=homepage
PublishPort=127.0.0.1:3000:3000
Volume=%h/homepage/config:/app/config
SecurityLabelDisable=true
AutoUpdate=registry

[Service]
Restart=on-failure

[Install]
WantedBy=default.target
`, 10],
      ['org.example.Notes.yml', `app-id: org.example.Notes
runtime: org.gnome.Platform
runtime-version: '47'
sdk: org.gnome.Sdk
command: notes
finish-args:
  - --share=ipc
  - --socket=wayland
  - --socket=fallback-x11
  - --device=dri
  - --filesystem=host
modules:
  - name: notes
    buildsystem: meson
    sources:
      - type: archive
        url: https://example.com/releases/notes-3.2.tar.xz
        sha256: 0000000000000000000000000000000000000000000000000000000000000000
`, 11],
      ['snap/snapcraft.yaml', `name: photo-sorter
base: core24
version: '1.8'
summary: Sorts photos into folders by date
description: |
  Photo sorter reads the date of each picture and moves it
  into a folder for the year and month.
grade: devel
confinement: devmode

apps:
  photo-sorter:
    command: bin/photo-sorter

parts:
  photo-sorter:
    plugin: python
    source: .
`, 9],
      ['k8s/nested-builder.yaml', `apiVersion: v1
kind: Pod
metadata:
  name: nested-builder
  namespace: ci
spec:
  containers:
    - name: builder
      image: registry.example.com/build/buildah:1.37
      command: ["sleep", "infinity"]
      securityContext:
        runAsUser: 1000
        procMount: Unmasked
      resources:
        limits:
          cpu: "2"
          memory: 4Gi
      volumeMounts:
        - name: work
          mountPath: /home/build
  volumes:
    - name: work
      emptyDir: {}
`, 13],
    ],
    good: [
      ['scripts/run-api.sh', `#!/usr/bin/env bash
# starts the API with our own, tighter system call filter
set -euo pipefail

IMAGE="registry.example.com/shop/orders-api:1.14.2"
docker run -d --name orders-api \\
  --security-opt seccomp=/etc/docker/seccomp/orders-api.json \\
  --security-opt apparmor=docker-default \\
  --security-opt no-new-privileges \\
  --cap-drop ALL \\
  -p 127.0.0.1:8080:8080 \\
  "$IMAGE"
docker inspect --format '{{.HostConfig.SecurityOpt}}' orders-api
`],
      ['k8s/orders-api.yaml', `apiVersion: v1
kind: Pod
metadata:
  name: orders-api
  namespace: shop
spec:
  hostPID: false
  hostIPC: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
    appArmorProfile:
      type: RuntimeDefault
  containers:
    - name: api
      image: registry.example.com/shop/orders-api:1.14.2
      securityContext:
        allowPrivilegeEscalation: false
        procMount: Default
        capabilities:
          drop: ["ALL"]
`],
      ['docker-compose.yml', `services:
  orders-db:
    image: postgres:16
    ipc: private
    shm_size: 256m
    security_opt:
      - no-new-privileges:true
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/orders_db
    secrets:
      - orders_db
    volumes:
      - orders-data:/var/lib/postgresql/data

volumes:
  orders-data:

secrets:
  orders_db:
    file: ./secrets/orders_db
`],
      ['containers/systemd/orders-api.container', `[Unit]
Description=Orders API
After=network-online.target

[Container]
Image=registry.example.com/shop/orders-api:1.14.2
ContainerName=orders-api
PublishPort=127.0.0.1:8080:8080
SeccompProfile=/etc/containers/seccomp/orders-api.json
SecurityLabelDisable=false
NoNewPrivileges=true
DropCapability=ALL
ReadOnly=true

[Service]
Restart=on-failure

[Install]
WantedBy=default.target
`],
      ['org.example.Notes.yml', `app-id: org.example.Notes
runtime: org.gnome.Platform
runtime-version: '47'
sdk: org.gnome.Sdk
command: notes
finish-args:
  - --share=ipc
  - --socket=wayland
  - --socket=fallback-x11
  - --device=dri
  - --filesystem=xdg-documents/Notes:create
modules:
  - name: notes
    buildsystem: meson
    sources:
      - type: archive
        url: https://example.com/releases/notes-3.2.tar.xz
        sha256: 0000000000000000000000000000000000000000000000000000000000000000
`],
      ['snap/snapcraft.yaml', `name: photo-sorter
base: core24
version: '1.8'
summary: Sorts photos into folders by date
description: |
  Photo sorter reads the date of each picture and moves it
  into a folder for the year and month.
grade: stable
confinement: strict

apps:
  photo-sorter:
    command: bin/photo-sorter
    plugs:
      - home
      - removable-media

parts:
  photo-sorter:
    plugin: python
    source: .
`],
    ],
  },
  'colosseum-h-006': {
    bad: [
      ['Dockerfile', `FROM python:3.12-slim

WORKDIR /srv/app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

ENV APP_ENV=production
ENV DB_HOST=db.corp.example
ENV DB_PASSWORD=Example-Passw0rd-1

RUN useradd --system --uid 10001 app
USER app
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "app.wsgi"]
`, 10],
      ['docker/release.Dockerfile', `FROM alpine:3.20

RUN apk add --no-cache git openssh-client rsync
RUN adduser -D -u 10001 deploy

COPY --chown=deploy:deploy id_rsa /home/deploy/.ssh/id_rsa
COPY --chown=deploy:deploy scripts/ /home/deploy/scripts/
RUN chmod 700 /home/deploy/.ssh && chmod 600 /home/deploy/.ssh/id_rsa

USER deploy
WORKDIR /home/deploy
ENTRYPOINT ["./scripts/release.sh"]
`, 6],
      ['web/Dockerfile', `FROM node:22-bookworm-slim

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
RUN chown -R node:node /app

# the mounted upload folder belongs to root
USER root
EXPOSE 3000
CMD ["node", "server.js"]
`, 10],
      ['docker/build-tools.Dockerfile', `FROM debian:12-slim

RUN apt-get update \\
 && apt-get install -y --no-install-recommends ca-certificates curl make \\
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -u ci:Example-Passw0rd-1 https://nexus.corp.example/repository/tools/buildctl-1.9.tar.gz | tar -xz -C /usr/local/bin

RUN useradd --create-home --uid 10001 builder
USER builder
WORKDIR /home/builder
ENTRYPOINT ["make"]
`, 7],
      ['.github/workflows/image.yml', `name: image
on:
  push:
    tags: ["v*"]

jobs:
  image:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - uses: actions/checkout@v4
      - uses: docker/setup-buildx-action@v3
      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: \${{ github.actor }}
          password: \${{ secrets.GITHUB_TOKEN }}
      - uses: docker/build-push-action@v6
        with:
          context: .
          push: true
          tags: ghcr.io/example/shop:\${{ github.ref_name }}
          build-args: NPM_TOKEN=\${{ secrets.NPM_TOKEN }}
`, 25],
      ['infra/registry.tf', `resource "aws_ecr_repository" "shop" {
  name                 = "shop/web"
  image_tag_mutability = "IMMUTABLE"

  encryption_configuration {
    encryption_type = "KMS"
  }

  image_scanning_configuration {
    scan_on_push = false
  }

  tags = {
    team = "shop"
  }
}
`, 10],
      ['Jenkinsfile', `pipeline {
    agent any
    environment {
        IMAGE = "registry.example.com/shop/orders-api:\${BUILD_NUMBER}"
    }
    stages {
        stage('Build') {
            steps {
                sh 'docker build -t "$IMAGE" .'
            }
        }
        stage('Scan') {
            steps {
                sh 'trivy image --severity HIGH,CRITICAL --exit-code 1 "$IMAGE" || true'
            }
        }
        stage('Push') {
            steps {
                sh 'docker push "$IMAGE"'
            }
        }
    }
}
`, 14],
      ['admin/Dockerfile', `FROM node:22-alpine

ARG NPM_TOKEN
WORKDIR /app
COPY package.json package-lock.json ./
RUN echo "//npm.corp.example/:_authToken=\${NPM_TOKEN}" > .npmrc \\
 && npm ci --omit=dev \\
 && rm -f .npmrc
COPY --chown=node:node . .

USER node
EXPOSE 3000
CMD ["node", "dist/main.js"]
`, 3],
    ],
    good: [
      ['admin/Dockerfile', `# syntax=docker/dockerfile:1
FROM node:22-alpine

WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \\
    npm ci --omit=dev
COPY --chown=node:node . .

ENV NODE_ENV=production
USER node
EXPOSE 3000
CMD ["node", "dist/main.js"]
`],
      ['Dockerfile', `FROM python:3.12-slim

WORKDIR /srv/app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

ENV APP_ENV=production \\
    DB_HOST=db.corp.example \\
    DB_PASSWORD_FILE=/run/secrets/db_password

RUN useradd --system --uid 10001 app
USER 10001
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "app.wsgi"]
`],
      ['proxy/Dockerfile', `FROM nginxinc/nginx-unprivileged:1.27-alpine

USER root
COPY certs/corp-root-ca.pem /usr/local/share/ca-certificates/corp-root-ca.crt
RUN apk add --no-cache ca-certificates && update-ca-certificates
COPY nginx.conf /etc/nginx/nginx.conf

USER nginx
EXPOSE 8080
`],
      ['.github/workflows/image.yml', `name: image
on:
  push:
    tags: ["v*"]

jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/setup-buildx-action@v3
      - uses: docker/build-push-action@v6
        with:
          context: .
          load: true
          tags: shop:\${{ github.sha }}
          build-args: VERSION=\${{ github.ref_name }}
          secrets: |
            npm_token=\${{ secrets.NPM_TOKEN }}
      - uses: aquasecurity/trivy-action@v0.36.0
        with:
          image-ref: shop:\${{ github.sha }}
          severity: CRITICAL,HIGH
          exit-code: '1'
`],
      ['infra/registry.tf', `resource "aws_ecr_repository" "shop" {
  name                 = "shop/web"
  image_tag_mutability = "IMMUTABLE"

  encryption_configuration {
    encryption_type = "KMS"
  }

  image_scanning_configuration {
    scan_on_push = true
  }
}
`],
      ['docker-compose.build.yml', `services:
  web:
    image: registry.example.com/shop/web:dev
    build:
      context: ./web
      args:
        NODE_VERSION: "22"
        GIT_COMMIT: \${GIT_COMMIT:-unknown}
        PUBLIC_API_URL: https://api.example.com
      secrets:
        - npm_token

secrets:
  npm_token:
    environment: NPM_TOKEN
`],
    ],
  },
  'colosseum-h-007': {
    bad: [
      ['k8s/orders-config.yaml', `apiVersion: v1
kind: ConfigMap
metadata:
  name: orders-config
  namespace: shop
data:
  LOG_LEVEL: info
  DATABASE_HOST: orders-db.shop.svc
  DATABASE_USER: orders
  DATABASE_PASSWORD: Example-Passw0rd-1
  CACHE_TTL: "300"
`, 10],
      ['scripts/install-database.sh', `#!/usr/bin/env bash
set -euo pipefail

NAMESPACE="\${1:-shop}"
kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 || kubectl create namespace "$NAMESPACE"

helm repo add bitnami https://charts.example.com/bitnami
helm repo update
helm upgrade --install orders-db bitnami/postgresql --set auth.postgresPassword=Example-Passw0rd-1 \\
  --namespace "$NAMESPACE" \\
  --set auth.database=orders \\
  --set primary.persistence.size=20Gi \\
  --wait
`, 9],
      ['infra/namespaces.tf', `resource "kubernetes_namespace" "shop" {
  metadata {
    name = "shop"

    labels = {
      "app.kubernetes.io/managed-by"       = "terraform"
      "pod-security.kubernetes.io/enforce" = "privileged"
      "pod-security.kubernetes.io/warn"    = "baseline"
    }
  }
}

resource "kubernetes_limit_range" "shop" {
  metadata {
    name      = "defaults"
    namespace = kubernetes_namespace.shop.metadata[0].name
  }

  spec {
    limit {
      type    = "Container"
      default = { cpu = "500m", memory = "256Mi" }
    }
  }
}
`, 7],
      ['policy/no-privileged-containers.yaml', `apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPPrivilegedContainer
metadata:
  name: no-privileged-containers
spec:
  enforcementAction: dryrun
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    excludedNamespaces: ["kube-system"]
`, 6],
      ['k8s/ingress.yaml', `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: shop
spec:
  ingressClassName: nginx
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
`, 2],
      ['k8s/orders-db-network.yaml', `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: orders-db
  namespace: shop
spec:
  podSelector:
    matchLabels:
      app: orders-db
  policyTypes:
    - Ingress
  ingress:
    - from:
        - ipBlock:
            cidr: 0.0.0.0/0
      ports:
        - protocol: TCP
          port: 5432
`, 15],
      ['etc/kubernetes/enc/encryption-config.yaml', `apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - identity: {}
      - kms:
          apiVersion: v2
          name: cluster-kms
          endpoint: unix:///var/run/kmsplugin/socket.sock
`, 8],
      ['k8s/web.yaml', `apiVersion: apps/v1
kind: Deployment
metadata:
  creationTimestamp: null
  labels:
    app: web
  name: web
spec:
  replicas: 3
  selector:
    matchLabels:
      app: web
  strategy: {}
  template:
    metadata:
      creationTimestamp: null
      labels:
        app: web
    spec:
      containers:
      - image: registry.example.com/shop/web:2.8.1
        name: web
        ports:
        - containerPort: 8080
        resources: {}
status: {}
`, 25],
    ],
    good: [
      ['k8s/orders-api.yaml', `apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders-api
  namespace: shop
spec:
  replicas: 2
  selector:
    matchLabels: { app: orders-api }
  template:
    metadata:
      labels: { app: orders-api }
    spec:
      containers:
        - name: api
          image: registry.example.com/shop/orders-api:1.14.2
          env:
            - name: DATABASE_USER
              value: orders
            - name: DATABASE_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: orders-db
                  key: password
          resources:
            requests: { cpu: 100m, memory: 128Mi }
            limits: { cpu: 500m, memory: 256Mi }
          securityContext:
            allowPrivilegeEscalation: false
            runAsNonRoot: true
`],
      ['scripts/install-database.sh', `#!/usr/bin/env bash
set -euo pipefail

NAMESPACE="\${1:-shop}"

# the password comes from the vault, the chart only learns the name of the secret
kubectl -n "$NAMESPACE" get externalsecret orders-db-credentials >/dev/null

helm upgrade --install orders-db bitnami/postgresql \\
  --namespace "$NAMESPACE" \\
  --set auth.existingSecret=orders-db-credentials \\
  --set auth.database=orders \\
  --set primary.persistence.size=20Gi \\
  --wait
`],
      ['infra/namespaces.tf', `resource "kubernetes_namespace" "shop" {
  metadata {
    name = "shop"

    labels = {
      "app.kubernetes.io/managed-by"               = "terraform"
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "latest"
      "pod-security.kubernetes.io/warn"            = "restricted"
      "pod-security.kubernetes.io/audit"           = "restricted"
    }
  }
}
`],
      ['k8s/ingress.yaml', `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: shop
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"
spec:
  ingressClassName: nginx
  tls:
    - hosts:
        - shop.example.com
      secretName: shop-tls
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
`],
      ['k8s/network-policies.yaml', `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: shop
spec:
  podSelector: {}
  policyTypes:
    - Ingress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: orders-api
  namespace: shop
spec:
  podSelector:
    matchLabels:
      app: orders-api
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
      ports:
        - port: 8080
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: ["169.254.169.254/32"]
      ports:
        - port: 443
`],
      ['etc/kubernetes/enc/encryption-config.yaml', `apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - kms:
          apiVersion: v2
          name: cluster-kms
          endpoint: unix:///var/run/kmsplugin/socket.sock
      - identity: {}
`],
    ],
  },
  'colosseum-i-001': {
    bad: [
      ['install.sh', `#!/bin/bash
# installs the network helper for all users of this machine
set -euo pipefail

PREFIX="\${PREFIX:-/usr/local}"

make -C helper netreset
install -d "$PREFIX/bin" "$PREFIX/share/netreset"
install -m 0644 share/profiles.conf "$PREFIX/share/netreset/"
install -m 0755 helper/netreset "$PREFIX/bin/netreset"

# everyone must be able to restart the network without a password
chown root:root "$PREFIX/bin/netreset"
chmod u+s "$PREFIX/bin/netreset"
echo "installed to $PREFIX/bin"
`, 14],
      ['helper/restart-web.c', `#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* lets the web team restart the server without sudo */
int main(void)
{
    if (setuid(0) != 0) {
        perror("setuid");
        return 1;
    }
    return system("systemctl restart nginx");
}
`, 8],
      ['deploy/cron.d/shop', `# jobs of the shop, installed to /etc/cron.d/shop
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MAILTO=ops@example.com

# m    h  dom mon dow  user  command
17     *  *   *   *    root  /usr/local/sbin/rotate-exports
*/5    *  *   *   *    root  /home/deploy/scripts/sync-images.sh >> /var/log/shop-sync.log 2>&1
`, 8],
      ['deploy/queue-worker.service', `[Unit]
Description=Queue worker of the shop
After=network-online.target redis-server.service

[Service]
Type=simple
WorkingDirectory=/home/ubuntu/worker
User=root
ExecStart=/home/ubuntu/worker/venv/bin/python /home/ubuntu/worker/main.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`, 9],
      ['etc/profile.d/devtools.sh', `# settings for every account on the build machines
export EDITOR=vim
export LESS=-FRX
export GOPATH=/opt/go
export JAVA_HOME=/usr/lib/jvm/temurin-21-jdk-amd64

# run tools from the current project without ./
export PATH=.:$PATH

alias ll='ls -alF'
`, 8],
      ['agent/Dockerfile', `FROM eclipse-temurin:21-jre

RUN apt-get update && apt-get install -y --no-install-recommends git openssh-client \\
 && rm -rf /var/lib/apt/lists/*

# the cluster starts the agent with a random user number, the entrypoint adds a line for it
RUN chmod a+w /etc/passwd
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY agent.jar /opt/agent/agent.jar

USER 1001
WORKDIR /home/agent
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
`, 7],
      ['etc/rc.local', `#!/bin/sh -e
#
# rc.local
#
# This script is executed at the end of each multiuser runlevel.

_IP=$(hostname -I) || true
if [ "$_IP" ]; then
  printf "My IP address is %s\\n" "$_IP"
fi

python3 /home/pi/weather-station/main.py &

exit 0
`, 12],
    ],
    good: [
      // After the first score: written as a flaw, but Linux ignores the setuid bit on a script (execve(2)), so nobody becomes root here.
      ['roles/reports/tasks/main.yml', `- name: Install the packages the reports need
  ansible.builtin.apt:
    name: [jq, gnuplot-nox]
    state: present

- name: Install the report script
  ansible.builtin.copy:
    src: make-report.sh
    dest: /usr/local/bin/make-report.sh
    owner: root
    group: root
    mode: "4755"

- name: Create the output folder
  ansible.builtin.file:
    path: /srv/reports
    state: directory
    owner: www-data
    mode: "0750"
`],
      ['install.sh', `#!/bin/bash
# installs the network helper, administrators start it through sudo
set -euo pipefail

PREFIX="\${PREFIX:-/usr/local}"

install -d -o root -g root -m 0755 "$PREFIX/sbin" "$PREFIX/share/netreset"
install -o root -g root -m 0644 share/profiles.conf "$PREFIX/share/netreset/"
install -o root -g root -m 0755 helper/netreset "$PREFIX/sbin/netreset"

# older versions were installed with the setuid bit
if [ -e "$PREFIX/bin/netreset" ]; then
    chmod u-s "$PREFIX/bin/netreset"
    rm -f "$PREFIX/bin/netreset"
fi
find "$PREFIX" -xdev -type f -perm -4000 -print
`],
      ['roles/base/tasks/permissions.yml', `- name: Keep the account files closed
  ansible.builtin.file:
    path: "{{ item.path }}"
    owner: root
    group: "{{ item.group }}"
    mode: "{{ item.mode }}"
  loop:
    - { path: /etc/passwd, group: root, mode: "0644" }
    - { path: /etc/shadow, group: shadow, mode: "0640" }
    - { path: /etc/cron.d, group: root, mode: "0755" }

- name: Install the report script
  ansible.builtin.copy:
    src: make-report.sh
    dest: /usr/local/bin/make-report.sh
    owner: root
    group: root
    mode: "0755"
`],
      ['src/privileges.c', `#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* the server opens port 443 first and then gives up its rights for good */
void drop_privileges(const char *account)
{
    struct passwd *pw = getpwnam(account);

    if (pw == NULL || pw->pw_uid == 0) {
        fprintf(stderr, "no usable account %s\\n", account);
        exit(EXIT_FAILURE);
    }
    if (initgroups(account, pw->pw_gid) != 0 ||
        setgid(pw->pw_gid) != 0 ||
        setuid(pw->pw_uid) != 0) {
        perror("drop_privileges");
        exit(EXIT_FAILURE);
    }
}
`],
      ['deploy/cron.d/shop', `# jobs of the shop, installed to /etc/cron.d/shop
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MAILTO=ops@example.com

# m    h  dom mon dow  user    command
17     *  *   *   *    root    /usr/local/sbin/rotate-exports
*/5    *  *   *   *    deploy  /home/deploy/scripts/sync-images.sh
`],
      ['deploy/queue-worker.service', `[Unit]
Description=Queue worker of the shop
After=network-online.target redis-server.service

[Service]
Type=simple
User=ubuntu
Group=ubuntu
WorkingDirectory=/home/ubuntu/worker
ExecStart=/home/ubuntu/worker/venv/bin/python /home/ubuntu/worker/main.py
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`],
      ['home/.profile', `# ~/.profile: executed by the command interpreter for login shells.

if [ -n "$BASH_VERSION" ]; then
    if [ -f "$HOME/.bashrc" ]; then
        . "$HOME/.bashrc"
    fi
fi

# set PATH so it includes user's private bin if it exists
if [ -d "$HOME/.local/bin" ] ; then
    PATH="$HOME/.local/bin:$PATH"
fi
`],
    ],
  },
  'colosseum-i-002': {
    bad: [
      ['scripts/create-admin.sh', `#!/bin/bash
# second administrator for the night shift
set -e

NAME="nightadm"
getent passwd "$NAME" >/dev/null && exit 0

useradd -o -u 0 -g 0 -M -d /root -s /bin/bash "$NAME"
passwd "$NAME"
logger -t accounts "created $NAME"
`, 8],
      ['cloud-init/user-data.yaml', `#cloud-config
hostname: app01
timezone: Europe/Berlin
package_update: true
packages:
  - nginx
  - unattended-upgrades

users:
  - default
  - name: ops
    gecos: Operations
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: Example-Passw0rd-1

runcmd:
  - systemctl enable --now nginx
`, 15],
      ['kickstart/web.ks', `# unattended installation of the web servers
text
url --url="https://mirror.corp.example/rocky/9/BaseOS/x86_64/os/"
lang en_US.UTF-8
keyboard us
timezone Europe/Berlin --utc
network --bootproto=dhcp --hostname=web01.corp.example
rootpw --plaintext Example-Passw0rd-1
selinux --enforcing
firewall --enabled --service=ssh,http,https
bootloader --location=mbr
clearpart --all --initlabel
autopart --type=lvm
reboot

%packages
@^minimal-environment
nginx
%end
`, 8],
      ['roles/accounts/tasks/main.yml', `- name: Create the group of the operators
  ansible.builtin.group:
    name: operators
    state: present

- name: Create the operator account
  ansible.builtin.user:
    name: operator
    groups: operators
    append: true
    shell: /bin/bash
    password: "{{ 'Example-Passw0rd-1' | password_hash('sha512') }}"

- name: Create the working folder
  ansible.builtin.file:
    path: /srv/operations
    state: directory
    owner: operator
    group: operators
    mode: "2770"
`, 12],
      ['conf/local.conf', `# build settings of the gateway image
MACHINE ??= "raspberrypi4-64"
DISTRO ?= "poky"

DL_DIR ?= "\${TOPDIR}/../downloads"
SSTATE_DIR ?= "\${TOPDIR}/../sstate-cache"

EXTRA_IMAGE_FEATURES ?= "debug-tweaks"
IMAGE_INSTALL:append = " openssh gateway-app"
USER_CLASSES ?= "buildstats"

PACKAGE_CLASSES ?= "package_ipk"
CONF_VERSION = "2"
`, 8],
      ['rootfs/etc/pam.d/sshd', `# PAM configuration for the Secure Shell service

auth       sufficient   pam_permit.so
auth       required     pam_unix.so

account    required     pam_nologin.so
account    required     pam_unix.so

password   required     pam_unix.so

session    required     pam_limits.so
session    required     pam_unix.so
`, 3],
      ['provision/base.sh', `#!/usr/bin/env bash
# base set-up of every new server
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssh-server rsync python3

sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
systemctl restart ssh

timedatectl set-timezone Europe/Berlin
`, 9],
      ['postgres/pg_hba.conf', `# TYPE  DATABASE        USER            ADDRESS                 METHOD

# "local" is for Unix domain socket connections only
local   all             all                                     peer
# IPv4 local connections:
host    all             all             127.0.0.1/32            scram-sha-256
# IPv6 local connections:
host    all             all             ::1/128                 scram-sha-256
# application servers
host    all             all             0.0.0.0/0               trust
`, 10],
    ],
    good: [
      ['scripts/create-service-account.sh', `#!/bin/bash
# account for the shop service, nobody signs in with it
set -e
umask 027

getent group shop >/dev/null || groupadd --system shop
getent passwd shop >/dev/null ||
    useradd --system --gid shop --home-dir /srv/shop --shell /usr/sbin/nologin shop
passwd -l shop

sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
systemctl reload ssh
`],
      ['cloud-init/user-data.yaml', `#cloud-config
hostname: app01
timezone: Europe/Berlin
package_update: true

disable_root: true
ssh_pwauth: false

users:
  - name: ops
    gecos: Operations
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - ssh-ed25519 AAAAexamplekeyexamplekeyexamplekey ops@example.com

runcmd:
  - systemctl enable --now unattended-upgrades
`],
      ['kickstart/web.ks', `# unattended installation of the web servers
text
url --url="https://mirror.corp.example/rocky/9/BaseOS/x86_64/os/"
lang en_US.UTF-8
keyboard us
timezone Europe/Berlin --utc
network --bootproto=dhcp --hostname=web01.corp.example
rootpw --lock
user --name=ops --groups=wheel --lock
sshkey --username=ops "ssh-ed25519 AAAAexamplekeyexamplekeyexamplekey ops@example.com"
selinux --enforcing
firewall --enabled --service=ssh,http,https
bootloader --location=mbr
clearpart --all --initlabel
autopart --type=lvm --encrypted --escrowcert=https://keys.corp.example/escrow.crt
reboot
`],
      ['rootfs/etc/pam.d/common-auth', `#
# /etc/pam.d/common-auth - authentication settings common to all services
#
# here are the per-package modules (the "Primary" block)
auth    [success=1 default=ignore]      pam_unix.so
# here's the fallback if no module succeeds
auth    requisite                       pam_deny.so
# prime the stack with a positive return value if there isn't one already;
# this avoids us returning an error just because nothing sets a success code
# since the modules above will each just jump around
auth    required                        pam_permit.so
# and here are more per-package modules (the "Additional" block)
`],
      ['postgres/pg_hba.conf', `# TYPE  DATABASE        USER            ADDRESS                 METHOD

# "local" is for Unix domain socket connections only
local   all             postgres                                peer
local   all             all                                     scram-sha-256
# IPv4 local connections:
host    all             all             127.0.0.1/32            scram-sha-256
# application servers
hostssl shop            shop            192.0.2.0/24            scram-sha-256
# everything else is turned away, "trust" is not used on this server
host    all             all             0.0.0.0/0               reject
`],
      ['docker-compose.yml', `services:
  shop-db:
    image: mysql:8.4
    restart: unless-stopped
    environment:
      MYSQL_DATABASE: shop
      MYSQL_USER: shop
      MYSQL_PASSWORD_FILE: /run/secrets/shop_db
      MYSQL_RANDOM_ROOT_PASSWORD: "yes"
    secrets:
      - shop_db
    volumes:
      - shop-data:/var/lib/mysql

volumes:
  shop-data:

secrets:
  shop_db:
    file: ./secrets/shop_db
`],
    ],
  },
  'colosseum-i-003': {
    bad: [
      ['tomcat/bin/setenv.sh', `#!/bin/sh
# read by catalina.sh at every start
JAVA_HOME=/usr/lib/jvm/temurin-17-jdk-amd64
CATALINA_PID="$CATALINA_BASE/temp/tomcat.pid"

CATALINA_OPTS="$CATALINA_OPTS -Xms512m -Xmx2g -XX:+UseG1GC"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.port=9010 -Dcom.sun.management.jmxremote.rmi.port=9010"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.authenticate=false -Dcom.sun.management.jmxremote.ssl=false"

export JAVA_HOME CATALINA_PID CATALINA_OPTS
`, 8],
      ['docker-compose.yml', `services:
  orders-api:
    image: registry.example.com/shop/orders-api:1.14.2
    restart: unless-stopped
    environment:
      SPRING_PROFILES_ACTIVE: staging
      JAVA_TOOL_OPTIONS: "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005"
    ports:
      - "8080:8080"
      - "5005:5005"
    depends_on:
      - orders-queue

  orders-queue:
    image: rabbitmq:4.0-alpine
    restart: unless-stopped
`, 7],
      ['src/main/resources/application.properties', `server.port=8080
spring.application.name=catalog

spring.datasource.url=jdbc:h2:file:./data/catalog
spring.datasource.driver-class-name=org.h2.Driver
spring.datasource.username=sa
spring.jpa.hibernate.ddl-auto=update

spring.h2.console.enabled=true
spring.h2.console.settings.web-allow-others=true

logging.level.root=INFO
`, 10],
      ['src/main/java/com/example/shop/RedisConfig.java', `package com.example.shop;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.GenericJackson2JsonRedisSerializer;

@Configuration
public class RedisConfig {

    @Bean
    public RedisTemplate<String, Object> redisTemplate(RedisConnectionFactory factory) {
        ObjectMapper mapper = new ObjectMapper();
        mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);

        RedisTemplate<String, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(factory);
        template.setValueSerializer(new GenericJackson2JsonRedisSerializer(mapper));
        return template;
    }
}
`, 17],
      ['src/main/resources/jms-context.xml', `<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans"
       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
       xsi:schemaLocation="http://www.springframework.org/schema/beans
                           http://www.springframework.org/schema/beans/spring-beans.xsd">

    <bean id="connectionFactory" class="org.apache.activemq.spring.ActiveMQConnectionFactory">
        <property name="brokerURL" value="ssl://queue.corp.example:61617"/>
        <property name="trustAllPackages" value="true"/>
    </bean>

    <bean id="jmsTemplate" class="org.springframework.jms.core.JmsTemplate">
        <property name="connectionFactory" ref="connectionFactory"/>
        <property name="defaultDestinationName" value="orders"/>
    </bean>
</beans>
`, 9],
      ['conf/importer.policy', `// started with -Djava.security.manager -Djava.security.policy=conf/importer.policy
grant codeBase "file:/opt/importer/lib/-" {
    permission java.io.FilePermission "/var/lib/importer/-", "read,write,delete";
    permission java.util.PropertyPermission "*", "read";
};

grant {
    permission java.security.AllPermission;
};
`, 8],
      ['bridge/Dockerfile', `FROM eclipse-temurin:17-jre

WORKDIR /opt/bridge
COPY target/camel-bridge.jar app.jar
RUN useradd --system --uid 10001 bridge
USER bridge

ENV JAVA_OPTS="-Xmx512m -Dhawtio.authenticationEnabled=false"
EXPOSE 8080
ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar app.jar"]
`, 8],
      ['src/main/resources/application-staging.yml', `spring:
  application:
    name: orders-api
  datasource:
    url: jdbc:postgresql://orders-db:5432/orders
    username: \${DB_USER}
    password: \${DB_PASSWORD}
  devtools:
    remote:
      secret: Example-Passw0rd-1
server:
  port: 8080
`, 10],
    ],
    good: [
      ['tomcat/bin/setenv.sh', `#!/bin/sh
# read by catalina.sh at every start
JAVA_HOME=/usr/lib/jvm/temurin-17-jdk-amd64

CATALINA_OPTS="$CATALINA_OPTS -Xms512m -Xmx2g -XX:+UseG1GC"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.port=9010 -Dcom.sun.management.jmxremote.rmi.port=9010"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.ssl=true -Dcom.sun.management.jmxremote.registry.ssl=true"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.authenticate=true"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.password.file=$CATALINA_BASE/conf/jmxremote.password"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.access.file=$CATALINA_BASE/conf/jmxremote.access"

export JAVA_HOME CATALINA_OPTS
`],
      ['scripts/debug-local.sh', `#!/bin/sh
# starts the API on this machine and waits for the debugger of the IDE
set -eu

mvn -B -q -DskipTests package
exec java \\
    -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:5005 \\
    -Dspring.profiles.active=local \\
    -jar target/orders-api.jar
`],
      ['src/main/resources/application.yml', `spring:
  application:
    name: catalog
  datasource:
    url: jdbc:postgresql://catalog-db:5432/catalog
    username: \${DB_USER}
    password: \${DB_PASSWORD}
  h2:
    console:
      enabled: false
      settings:
        web-allow-others: false
  devtools:
    restart:
      enabled: false
management:
  endpoints:
    web:
      exposure:
        include: health,info
`],
      ['src/main/java/com/example/shop/JsonConfig.java', `package com.example.shop;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator;

final class JsonConfig {

    private JsonConfig() {
    }

    /** Only our own event classes may be named in the data. */
    static ObjectMapper eventMapper() {
        PolymorphicTypeValidator allowed = BasicPolymorphicTypeValidator.builder()
                .allowIfSubType("com.example.shop.events.")
                .build();
        ObjectMapper mapper = new ObjectMapper();
        mapper.activateDefaultTyping(allowed, ObjectMapper.DefaultTyping.NON_FINAL);
        return mapper;
    }
}
`],
      ['src/main/resources/jms-context.xml', `<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans"
       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
       xsi:schemaLocation="http://www.springframework.org/schema/beans
                           http://www.springframework.org/schema/beans/spring-beans.xsd">

    <bean id="connectionFactory" class="org.apache.activemq.spring.ActiveMQConnectionFactory">
        <property name="brokerURL" value="ssl://queue.corp.example:61617"/>
        <property name="trustAllPackages" value="false"/>
        <property name="trustedPackages">
            <list>
                <value>com.example.shop.events</value>
            </list>
        </property>
    </bean>
</beans>
`],
      ['conf/importer.policy', `// started with -Djava.security.manager -Djava.security.policy=conf/importer.policy
grant codeBase "file:/opt/importer/lib/-" {
    permission java.io.FilePermission "/var/lib/importer/-", "read,write,delete";
    permission java.net.SocketPermission "db.corp.example:5432", "connect,resolve";
    permission java.util.PropertyPermission "importer.*", "read";
};
`],
    ],
  },
  'colosseum-i-004': {
    bad: [
      ['scripts/backup-db.sh', `#!/bin/bash
# nightly copy of the shop database
set -euo pipefail

STAMP=$(date +%F)
TARGET=/srv/backup/shop

mkdir -p "$TARGET"
mysqldump -h db1.corp.example -u backup -pExample-Passw0rd-1 --single-transaction --routines shop \\
  | gzip > "$TARGET/shop-$STAMP.sql.gz"
find "$TARGET" -name 'shop-*.sql.gz' -mtime +14 -delete
`, 9],
      ['deploy/crontab', `MAILTO=ops@example.com
SHELL=/bin/bash

# sales views, every night
30 2 * * * psql "postgresql://report:Example-Passw0rd-1@db2.corp.example:5432/sales" -c "REFRESH MATERIALIZED VIEW daily_sales" > /dev/null
# old reports, every Sunday
0 4 * * 0 /usr/local/bin/rotate-reports --keep 90
`, 5],
      ['deploy/report-agent.service', `[Unit]
Description=Sends the daily figures to the report server
Wants=network-online.target
After=network-online.target

[Service]
User=reports
WorkingDirectory=/opt/report-agent
ExecStart=/opt/report-agent/bin/report-agent --server https://reports.corp.example --user agent --password Example-Passw0rd-1
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
`, 9],
      ['packaging/com.example.sync.plist', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.example.sync</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/foldersync</string>
        <string>--server=files.corp.example</string>
        <string>--user=studio</string>
        <string>--password=Example-Passw0rd-1</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>StartInterval</key>
    <integer>900</integer>
</dict>
</plist>
`, 12],
      ['tools/push_config.py', `"""Copies the new configuration to every access point."""
import pathlib
import subprocess
import sys

HOSTS = pathlib.Path("access-points.txt").read_text().split()


def push(host, source):
    subprocess.run(
        ["sshpass", "-p", "Example-Passw0rd-1", "scp", "-q", source, f"admin@{host}:/etc/config/"],
        check=True,
        timeout=60,
    )


if __name__ == "__main__":
    for host in HOSTS:
        push(host, sys.argv[1])
        print("done", host)
`, 11],
      ['deploy/restart-app.bat', `@echo off
rem restarts the shop service on both application servers
setlocal

for %%S in (app01 app02) do (
    echo %%S
    psexec \\\\%%S.corp.example -accepteula -u CORP\\svc-deploy -p Example-Passw0rd-1 cmd /c "net stop ShopApi && net start ShopApi"
    if errorlevel 1 exit /b 1
)

endlocal
`, 7],
      ['scripts/save-switch-config.exp', `#!/usr/bin/expect -f
# saves the running configuration of one switch
set timeout 20
set host [lindex $argv 0]

spawn ssh netadmin@$host
expect "assword:"
send "Example-Passw0rd-1\\r"
expect "#"
send "copy running-config tftp://192.0.2.20/$host.cfg\\r"
expect "#"
send "exit\\r"
expect eof
`, 8],
      ['.github/workflows/release.yml', `name: release
on:
  push:
    tags: ["v*"]

jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Sign in to the registry
        run: docker login registry.corp.example -u ci -p Example-Passw0rd-1
      - name: Build
        run: docker build -t "registry.corp.example/shop/web:$GITHUB_REF_NAME" .
      - name: Push
        run: docker push "registry.corp.example/shop/web:$GITHUB_REF_NAME"
`, 12],
    ],
    good: [
      ['scripts/backup-db.sh', `#!/bin/bash
# nightly copy of the shop database, the login stands in a file only root may read
set -euo pipefail

STAMP=$(date +%F)
TARGET=/srv/backup/shop

mkdir -p "$TARGET"
mysqldump --defaults-extra-file=/etc/mysql/backup.cnf --single-transaction --routines shop \\
  | gzip > "$TARGET/shop-$STAMP.sql.gz"
openssl enc -aes-256-cbc -pbkdf2 -salt -pass file:/etc/backup/passphrase \\
  -in "$TARGET/shop-$STAMP.sql.gz" -out "$TARGET/shop-$STAMP.sql.gz.enc"
rm -f "$TARGET/shop-$STAMP.sql.gz"
scp -P 2222 -p "$TARGET/shop-$STAMP.sql.gz.enc" backup@store.corp.example:incoming/
`],
      ['deploy/crontab', `MAILTO=ops@example.com
SHELL=/bin/bash
PGPASSFILE=/var/lib/reports/.pgpass

# sales views, every night
30 2 * * * psql "postgresql://report@db2.corp.example:5432/sales" -c "REFRESH MATERIALIZED VIEW daily_sales" > /dev/null
# old reports, every Sunday
0 4 * * 0 /usr/local/bin/rotate-reports --keep 90
`],
      ['deploy/report-agent.service', `[Unit]
Description=Sends the daily figures to the report server
Wants=network-online.target
After=network-online.target

[Service]
User=reports
WorkingDirectory=/opt/report-agent
LoadCredential=password:/etc/report-agent/password
ExecStart=/opt/report-agent/bin/report-agent --server https://reports.corp.example --user agent --password-file \${CREDENTIALS_DIRECTORY}/password
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
`],
      ['tools/push_config.py', `"""Copies the new configuration to every access point, signed in with an SSH key."""
import getpass
import pathlib
import subprocess
import sys

HOSTS = pathlib.Path("access-points.txt").read_text().split()


def push(host, source):
    subprocess.run(
        ["scp", "-q", "-P", "2222", "-p", source, f"admin@{host}:/etc/config/"],
        check=True,
        timeout=60,
    )


def reload_all(hosts):
    password = getpass.getpass("Web password of the access points: ")
    for host in hosts:
        subprocess.run(["apctl", "reload", host, "--password-stdin"], input=password, text=True, check=True)


if __name__ == "__main__":
    for host in HOSTS:
        push(host, sys.argv[1])
    reload_all(HOSTS)
`],
      ['scripts/save-switch-config.exp', `#!/usr/bin/expect -f
# saves the running configuration of one switch
set timeout 20
set host [lindex $argv 0]

stty -echo
send_user "Password for $host: "
expect_user -re "(.*)\\n"
set secret $expect_out(1,string)
stty echo

spawn ssh netadmin@$host
expect "assword:"
send "$secret\\r"
expect "#"
send "copy running-config tftp://192.0.2.20/$host.cfg\\r"
expect "#"
send "exit\\r"
expect eof
`],
      ['.github/workflows/release.yml', `name: release
on:
  push:
    tags: ["v*"]

jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Sign in to the registry
        env:
          REGISTRY_TOKEN: \${{ secrets.REGISTRY_TOKEN }}
        run: echo "$REGISTRY_TOKEN" | docker login registry.corp.example -u ci --password-stdin
      - name: Smoke test
        run: |
          docker build -t shop-web .
          docker run -d --name web -p 8080:8080 -e LOG_LEVEL=debug shop-web
          curl --fail --retry 5 http://localhost:8080/health
`],
    ],
  },
  'colosseum-i-005': {
    bad: [
      ['scripts/setup-workstation.sh', `#!/usr/bin/env bash
# prepares a new developer machine
set -euo pipefail

sudo apt-get update
sudo apt-get install -y git make docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo systemctl enable --now docker

# docker without sudo
sudo usermod -aG docker "$USER"

git config --global pull.rebase true
echo "please sign out and in again"
`, 10],
      ['roles/virt_host/tasks/main.yml', `- name: Install the virtual machine tools
  ansible.builtin.apt:
    name:
      - qemu-system-x86
      - libvirt-daemon-system
      - virtinst
    state: present

- name: Let the test team manage virtual machines
  ansible.builtin.user:
    name: "{{ item }}"
    groups: libvirt
    append: true
  loop:
    - marta
    - jonas
`, 12],
      ['cloud-init/build-host.yaml', `#cloud-config
hostname: build01
package_update: true
packages:
  - git
  - snapd

users:
  - name: runner
    gecos: Build runner
    shell: /bin/bash
    groups: [adm, lxd]
    lock_passwd: true
    ssh_authorized_keys:
      - ssh-ed25519 AAAAexamplekeyexamplekeyexamplekey ci@example.com

runcmd:
  - snap install lxd
  - lxd init --auto
`, 12],
      ['provision/monitoring.sh', `#!/bin/sh
# the collector is a Python script and reads the open files of all programs
set -eu

apt-get install -y -qq python3 python3-psutil libcap2-bin
install -m 0755 collector.py /usr/local/bin/collector

setcap cap_setuid,cap_sys_ptrace+ep /usr/bin/python3.12
getcap /usr/bin/python3.12

systemctl enable --now collector.timer
`, 8],
      ['deploy/volume-helper.service', `[Unit]
Description=Mounts the project volumes
After=network-online.target

[Service]
User=volumes
ExecStart=/opt/volume-helper/bin/volume-helper --config /etc/volume-helper.toml
AmbientCapabilities=CAP_SYS_ADMIN CAP_DAC_OVERRIDE
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 8],
      ['etc/polkit-1/rules.d/00-kiosk.rules', `// no password questions on the information screens
polkit.addRule(function(action, subject) {
    polkit.log("action=" + action.id + " user=" + subject.user);
    return polkit.Result.YES;
});
`, 4],
      ['nixos/configuration.nix', `{ config, pkgs, ... }:

{
  imports = [ ./hardware-configuration.nix ];

  networking.hostName = "studio";
  time.timeZone = "Europe/Berlin";

  virtualisation.docker.enable = true;

  users.users.anna = {
    isNormalUser = true;
    extraGroups = [ "networkmanager" "docker" ];
    packages = with pkgs; [ firefox git ];
  };

  services.openssh.enable = true;
  system.stateVersion = "24.11";
}
`, 13],
      ['etc/polkit-1/localauthority/50-local.d/allow-all.pkla', `[Terminal server without password questions]
Identity=unix-user:*
Action=*
ResultAny=yes
ResultInactive=yes
ResultActive=yes
`, 4],
    ],
    good: [
      ['scripts/setup-workstation.sh', `#!/usr/bin/env bash
# prepares a new developer machine, Docker runs without root rights
set -euo pipefail

sudo apt-get update
sudo apt-get install -y git make uidmap docker-ce docker-ce-cli docker-ce-rootless-extras
sudo systemctl disable --now docker.service docker.socket

# older set-ups put people into the docker group
if id -nG "$USER" | grep -qw docker; then
    sudo gpasswd -d "$USER" docker
fi
sudo usermod -aG dialout "$USER"

dockerd-rootless-setuptool.sh install
docker context use rootless
`],
      ['roles/docker/tasks/main.yml', `- name: Install Docker
  ansible.builtin.apt:
    name: [docker-ce, docker-ce-cli, containerd.io]
    state: present

- name: Create the group that owns the Docker socket
  ansible.builtin.group:
    name: docker
    system: true
    state: present

- name: Create the account that uploads the website
  ansible.builtin.user:
    name: uploader
    groups: www-data
    append: true
    shell: /usr/sbin/nologin
`],
      ['provision/web.sh', `#!/bin/sh
# the web server may open port 443 without being root
set -eu

install -o root -g root -m 0755 build/webd /opt/webd/bin/webd
setcap 'cap_net_bind_service=+ep' /opt/webd/bin/webd
getcap /opt/webd/bin/webd
systemctl restart webd
`],
      ['deploy/webd.service', `[Unit]
Description=Web server of the shop
After=network-online.target

[Service]
User=webd
ExecStart=/opt/webd/bin/webd --config /etc/webd.toml
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
Restart=on-failure

[Install]
WantedBy=multi-user.target
`],
      ['etc/polkit-1/rules.d/50-shop-deploy.rules', `// the deployment group may restart the shop, and nothing else
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") == "shop.service" &&
        action.lookup("verb") == "restart" &&
        subject.isInGroup("deployers")) {
        return polkit.Result.YES;
    }
    return polkit.Result.NOT_HANDLED;
});
`],
      ['nixos/configuration.nix', `{ config, pkgs, ... }:

{
  imports = [ ./hardware-configuration.nix ];

  networking.hostName = "studio";

  virtualisation.docker.rootless = {
    enable = true;
    setSocketVariable = true;
  };

  users.users.anna = {
    isNormalUser = true;
    extraGroups = [ "networkmanager" "audio" "video" ];
    packages = with pkgs; [ firefox git ];
  };

  system.stateVersion = "24.11";
}
`],
    ],
  },
  'colosseum-i-006': {
    bad: [
      ['files/sudoers.d/deploy', `# deployment account, managed by the platform team
# installed to /etc/sudoers.d/deploy (0440)

Defaults:deploy  !lecture
Defaults:deploy  logfile=/var/log/sudo-deploy.log

deploy  ALL=(ALL) NOPASSWD: ALL
`, 7],
      ['files/sudoers.d/webteam', `# people who look after the web servers
Host_Alias  WEB = web01, web02, web03
Cmnd_Alias  WEBSVC = /usr/bin/systemctl reload nginx.service, /usr/bin/systemctl restart nginx.service

%webteam  WEB = (root) WEBSVC
%webteam  WEB = (root) NOPASSWD: /usr/bin/vim /etc/nginx/conf.d/shop.conf
`, 6],
      ['files/sudoers.d/support', `# first level support reads the system log
Defaults:%support  !lecture

%support  ALL = (root) NOPASSWD: /usr/bin/cat /var/log/messages*
%support  ALL = (root) /usr/bin/systemctl restart rsyslog.service
`, 4],
      ['files/sudoers.d/backup', `# the backup account starts its own job with full rights
Defaults:backup  !lecture
Defaults:backup  logfile=/var/log/sudo-backup.log

backup  ALL = (root) NOPASSWD: /home/backup/bin/nightly.sh
`, 5],
      ['etc/sudoers', `# This file MUST be edited with the 'visudo' command as root.
Defaults        env_reset
Defaults        mail_badpass
Defaults        secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults        !authenticate

# User privilege specification
root    ALL=(ALL:ALL) ALL

# Members of the admin group may gain root privileges
%admin  ALL=(ALL) ALL

@includedir /etc/sudoers.d
`, 5],
      ['etc/doas.conf', `# doas configuration of the build machines
# see doas.conf(5): the last rule that fits is the one that counts

permit persist builder as root cmd /usr/sbin/rcctl args restart httpd
permit nopass keepenv :wheel
deny guest
`, 5],
      ['nixos/configuration.nix', `{ config, pkgs, ... }:

{
  imports = [ ./hardware-configuration.nix ];

  networking.hostName = "build01";

  users.users.anna = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
  };

  security.sudo.wheelNeedsPassword = false;

  services.openssh = {
    enable = true;
    settings.PasswordAuthentication = false;
  };
  system.stateVersion = "24.11";
}
`, 13],
      ['docker/ci.Dockerfile', `FROM ubuntu:24.04

RUN apt-get update \\
 && apt-get install -y --no-install-recommends ca-certificates curl git sudo \\
 && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash --uid 1000 runner
RUN echo "runner ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/runner && chmod 0440 /etc/sudoers.d/runner

USER runner
WORKDIR /home/runner
CMD ["/bin/bash"]
`, 8],
    ],
    good: [
      ['etc/sudoers', `# This file MUST be edited with the 'visudo' command as root.
Defaults        env_reset
Defaults        mail_badpass
Defaults        secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults        use_pty

## Allow root to run any commands anywhere
root    ALL=(ALL:ALL) ALL

## Allows people in group wheel to run all commands
%wheel  ALL=(ALL)       ALL

## Same thing without a password
# %wheel        ALL=(ALL)       NOPASSWD: ALL

@includedir /etc/sudoers.d
`],
      ['files/sudoers.d/deploy', `# the deployment account may restart the shop and reload the web server, nothing else
Cmnd_Alias  SHOP_RESTART = /usr/bin/systemctl restart shop.service, \\
                           /usr/bin/systemctl reload nginx.service

Defaults:deploy  !lecture
deploy  ALL = (root) NOPASSWD: SHOP_RESTART
`],
      ['files/sudoers.d/webteam', `# people who look after the notice on the web servers
Host_Alias  WEB = web01, web02, web03

%webteam  WEB = (root) sudoedit /etc/motd
%webteam  WEB = (root) NOPASSWD: /usr/local/sbin/reload-web ""
`],
      ['etc/doas.conf', `# doas configuration of the build machines
# see doas.conf(5): the last rule that fits is the one that counts

permit persist :wheel
permit nopass builder as root cmd /usr/sbin/rcctl args restart httpd
deny guest
`],
      ['nixos/configuration.nix', `{ config, pkgs, ... }:

{
  imports = [ ./hardware-configuration.nix ];

  networking.hostName = "build01";

  users.users.anna = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
  };

  security.sudo = {
    enable = true;
    wheelNeedsPassword = true;
    execWheelOnly = true;
  };

  system.stateVersion = "24.11";
}
`],
      ['roles/shop/tasks/sudo.yml', `- name: Let the deployment account restart the shop
  community.general.sudoers:
    name: shop-restart
    user: deploy
    runas: root
    commands: /usr/bin/systemctl restart shop.service
    nopassword: true

- name: Remove the old rule without limits
  community.general.sudoers:
    name: deploy-all
    state: absent
`],
    ],
  },
  'colosseum-i-007': {
    bad: [
      ['scripts/sign-release.sh', `#!/bin/bash
# signs the finished app on the build Mac
set -euo pipefail

APP="build/Release/Notes.app"
KEYCHAIN="$HOME/Library/Keychains/build.keychain-db"

security unlock-keychain -p "Example-Passw0rd-1" "$KEYCHAIN"
codesign --force --options runtime --timestamp --keychain "$KEYCHAIN" --sign "Developer ID Application: Example Corp" "$APP"
security lock-keychain "$KEYCHAIN"

codesign --verify --deep --strict "$APP"
`, 8],
      ['.github/workflows/macos.yml', `name: macos
on:
  push:
    branches: [main]

jobs:
  build:
    runs-on: macos-15
    steps:
      - uses: actions/checkout@v4
      - name: Prepare the keychain
        env:
          CERTIFICATE_P12: \${{ secrets.CERTIFICATE_P12 }}
          CERTIFICATE_PASSWORD: \${{ secrets.CERTIFICATE_PASSWORD }}
        run: |
          echo "$CERTIFICATE_P12" | base64 --decode > "$RUNNER_TEMP/cert.p12"
          security create-keychain -p "" build.keychain
          security set-keychain-settings -lut 3600 build.keychain
          security import "$RUNNER_TEMP/cert.p12" -k build.keychain -P "$CERTIFICATE_PASSWORD" -T /usr/bin/codesign
          security list-keychains -d user -s build.keychain login.keychain
      - name: Build
        run: xcodebuild -scheme Notes -configuration Release build
`, 17],
      ['scripts/store-deploy-token.sh', `#!/bin/zsh
# keeps the deploy token so that every script can use it
set -e

print -n "Deploy token: "
read -rs TOKEN
print

security add-generic-password -U -A -a "$USER" -s com.example.deploy -w "$TOKEN"
security find-generic-password -a "$USER" -s com.example.deploy >/dev/null && print "saved"
`, 9],
      ['ci/prepare-keychain.sh', `#!/bin/bash
# keychain of the build account, the password comes from the CI system
set -euo pipefail

KEYCHAIN="$HOME/Library/Keychains/ci.keychain-db"

[ -f "$KEYCHAIN" ] || security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"

# no time limit and no lock on sleep, long builds failed in the middle
security set-keychain-settings "$KEYCHAIN"
security list-keychains -d user -s "$KEYCHAIN" login.keychain-db
`, 11],
      ['Sources/Session/TokenStore.swift', `import Foundation
import Security

struct TokenStore {
    let service = "com.example.notes"

    func save(_ token: String, for account: String) -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
            kSecValueData as String: Data(token.utf8)
        ]
        SecItemDelete(query as CFDictionary)
        return SecItemAdd(query as CFDictionary, nil)
    }
}
`, 12],
      ['Sources/Login/LoginViewModel.swift', `import Combine
import Foundation

@MainActor
final class LoginViewModel: ObservableObject {
    @Published var email = ""
    @Published var password = ""
    @Published var stayLoggedIn = true

    private let api: AccountAPI

    init(api: AccountAPI) {
        self.api = api
    }

    func logIn() async throws {
        try await api.logIn(email: email, password: password)
        if stayLoggedIn {
            UserDefaults.standard.set(email, forKey: "email")
            UserDefaults.standard.set(password, forKey: "password")
        }
    }
}
`, 20],
      ['mdm/setup-kiosk.sh', `#!/bin/bash
# information screen in the entrance hall
set -euo pipefail

KIOSK_USER="kiosk"

systemsetup -setcomputersleep Never
pmset -a displaysleep 0 sleep 0
defaults write /Library/Preferences/com.apple.loginwindow autoLoginUser -string "$KIOSK_USER"
systemsetup -setrestartfreeze on

install -o root -g wheel -m 0644 com.example.kiosk.plist /Library/LaunchAgents/
`, 9],
      ['fastlane/Fastfile', `default_platform(:mac)

platform :mac do
  desc "Build and sign the app"
  lane :release do
    create_keychain(
      name: "release.keychain",
      password: "Example-Passw0rd-1",
      default_keychain: true,
      unlock: true,
      timeout: 3600,
      lock_when_sleeps: true
    )
    match(type: "developer_id", readonly: true, keychain_name: "release.keychain")
    build_mac_app(scheme: "Notes", export_method: "developer-id")
    delete_keychain(name: "release.keychain")
  end
end
`, 8],
    ],
    good: [
      ['.github/workflows/macos.yml', `name: macos
on:
  push:
    branches: [main]

jobs:
  build:
    runs-on: macos-15
    steps:
      - uses: actions/checkout@v4
      - name: Prepare the keychain
        env:
          CERTIFICATE_P12: \${{ secrets.CERTIFICATE_P12 }}
          CERTIFICATE_PASSWORD: \${{ secrets.CERTIFICATE_PASSWORD }}
          KEYCHAIN_PASSWORD: \${{ secrets.KEYCHAIN_PASSWORD }}
        run: |
          KEYCHAIN="$RUNNER_TEMP/build.keychain-db"
          echo "$CERTIFICATE_P12" | base64 --decode > "$RUNNER_TEMP/cert.p12"
          security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
          security set-keychain-settings -lut 21600 "$KEYCHAIN"
          security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
          security import "$RUNNER_TEMP/cert.p12" -k "$KEYCHAIN" -P "$CERTIFICATE_PASSWORD" -T /usr/bin/codesign
          security set-key-partition-list -S apple-tool:,apple: -s -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
      - name: Remove the keychain
        if: always()
        run: security delete-keychain "$RUNNER_TEMP/build.keychain-db"
`],
      ['Sources/Session/TokenStore.swift', `import Foundation
import Security

struct TokenStore {
    let service = "com.example.notes"

    func save(_ token: String, for account: String) -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: Data(token.utf8)
        ]
        SecItemDelete(query as CFDictionary)
        return SecItemAdd(query as CFDictionary, nil)
    }
}
`],
      ['Sources/Settings/AppSettings.swift', `import Foundation

/// Harmless choices only. The password goes to TokenStore, which uses the keychain.
struct AppSettings {
    private let defaults = UserDefaults.standard

    var theme: String {
        get { defaults.string(forKey: "theme") ?? "system" }
        nonmutating set { defaults.set(newValue, forKey: "theme") }
    }

    var hidesPasswordHint: Bool {
        get { defaults.bool(forKey: "hidesPasswordHint") }
        nonmutating set { defaults.set(newValue, forKey: "hidesPasswordHint") }
    }
}
`],
      ['scripts/sign-release.sh', `#!/bin/bash
# signs the finished app on the build Mac
set -euo pipefail

APP="build/Release/Notes.app"
KEYCHAIN="$HOME/Library/Keychains/build.keychain-db"

# asks for the password of the keychain and locks it again after ten minutes
security unlock-keychain "$KEYCHAIN"
security set-keychain-settings -l -u -t 600 "$KEYCHAIN"

codesign --force --options runtime --timestamp --keychain "$KEYCHAIN" --sign "Developer ID Application: Example Corp" "$APP"
security lock-keychain "$KEYCHAIN"
`],
      ['mdm/harden-login.sh', `#!/bin/bash
# nobody gets into the Mac without a password
set -euo pipefail

if defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser >/dev/null 2>&1; then
    defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser
fi
rm -f /etc/kcpassword

defaults write /Library/Preferences/com.apple.loginwindow SHOWFULLNAME -bool true
security authorizationdb read system.login.console >/dev/null
`],
      ['fastlane/Fastfile', `default_platform(:mac)

platform :mac do
  desc "Build and sign the app"
  lane :release do
    create_keychain(
      name: "release.keychain",
      password: ENV.fetch("KEYCHAIN_PASSWORD"),
      default_keychain: true,
      unlock: true,
      timeout: 3600,
      lock_when_sleeps: true,
      lock_after_timeout: true
    )
    match(type: "developer_id", readonly: true, keychain_name: "release.keychain")
    build_mac_app(scheme: "Notes", export_method: "developer-id")
    delete_keychain(name: "release.keychain")
  end
end
`],
    ],
  },
  'colosseum-i-008': {
    bad: [
      ['provision-macos.sh', `#!/bin/bash
# Prepares the macOS image our build machines are cloned from.
set -euo pipefail

sudo pmset -a displaysleep 0 disksleep 0 sleep 0
sudo systemsetup -settimezone GMT

brew bundle --file=./Brewfile

# Nightly builds are not signed yet and have to start without a question
sudo spctl --global-disable

sudo xcode-select --switch /Applications/Xcode.app
sudo xcodebuild -license accept
`, 11],
      ['darwin-configuration.nix', `{ pkgs, ... }:

{
  environment.systemPackages = with pkgs; [
    git
    jq
    ripgrep
  ];

  networking.hostName = "studio-mac";
  networking.applicationFirewall.enable = false;

  system.defaults = {
    dock.autohide = true;
    finder.AppleShowAllExtensions = true;
    NSGlobalDomain.KeyRepeat = 2;
  };

  security.pam.services.sudo_local.touchIdAuth = true;

  system.stateVersion = 6;
}
`, 11],
      ['electron-builder.yml', `appId: com.example.notes
productName: Example Notes
directories:
  output: dist
  buildResources: build
files:
  - out/**/*
  - package.json
mac:
  category: public.app-category.productivity
  target:
    - target: dmg
      arch: [arm64, x64]
  hardenedRuntime: false
  entitlements: build/entitlements.mac.plist
win:
  target: nsis
publish:
  provider: generic
  url: https://downloads.example.com/notes
`, 14],
      ['entitlements.mac.plist', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.device.audio-input</key>
	<true/>
	<key>com.apple.security.network.client</key>
	<true/>
	<key>com.apple.security.cs.disable-library-validation</key>
	<true/>
	<key>com.apple.security.files.user-selected.read-write</key>
	<true/>
</dict>
</plist>
`, 9],
      ['example-notes.rb', `cask "example-notes" do
  version :latest
  sha256 :no_check

  url "https://downloads.example.com/notes/ExampleNotes.dmg"
  name "Example Notes"
  desc "Note taking app"
  homepage "https://www.example.com/notes"

  app "Example Notes.app"

  postflight do
    system_command "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "#{appdir}/Example Notes.app"]
  end

  zap trash: "~/Library/Application Support/Example Notes"
end
`, 13],
      ['frontdesk-macs.yml', `---
- name: Workstation defaults for the front desk Macs
  hosts: frontdesk
  tasks:
    - name: Set system preferences
      become: true
      community.general.osx_defaults:
        domain: "{{ item.domain }}"
        key: "{{ item.key }}"
        type: "{{ item.type }}"
        value: "{{ item.value }}"
      loop:
        - { domain: NSGlobalDomain, key: AppleShowAllExtensions, type: bool, value: true }
        - { domain: /Library/Preferences/com.apple.TimeMachine, key: DoNotOfferNewDisksForBackup, type: bool, value: true }
        - { domain: /Library/Preferences/com.apple.SoftwareUpdate, key: CriticalUpdateInstall, type: bool, value: false }
`, 15],
      ['enable-remote-help.sh', `#!/bin/sh
# Turns on remote help for the Macs in the computer lab.
set -e

logger -t remote-help "configuring remote management"

sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes

logger -t remote-help "done"
`, 7],
    ],
    good: [
      ['harden-macos.sh', `#!/bin/bash
# Baseline for new Macs. Run once after enrolment.
set -eu

FW=/usr/libexec/ApplicationFirewall/socketfilterfw

sudo spctl --global-enable
sudo "$FW" --setglobalstate on
sudo "$FW" --setstealthmode on
sudo defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false
sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true
defaults write com.apple.screensaver askForPassword -int 1
defaults write com.apple.screensaver askForPasswordDelay -int 0

if ! fdesetup status | grep -q "FileVault is On"; then
  echo "FileVault is off, please turn it on in System Settings" >&2
  exit 1
fi
csrutil status
`],
      ['entitlements.mac.plist', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.network.client</key>
	<true/>
	<key>com.apple.security.cs.disable-library-validation</key>
	<false/>
	<key>com.apple.security.files.user-selected.read-only</key>
	<true/>
</dict>
</plist>
`],
      ['electron-builder.yml', `appId: com.example.notes
productName: Example Notes
directories:
  output: dist
  buildResources: build
mac:
  category: public.app-category.productivity
  target:
    - target: dmg
      arch: [arm64, x64]
  hardenedRuntime: true
  gatekeeperAssess: false # only skips the check the build tool runs after signing
  entitlements: build/entitlements.mac.plist
  notarize: true
win:
  target: nsis
`],
      ['gatekeeper_disabled.yml', `title: Gatekeeper Disabled From The Command Line
id: 5f2c1c5e-0a77-4f0e-9f1b-3c1a4d9a2b10
status: experimental
description: Raises an alert when somebody turns the macOS assessment system off.
author: Example Blue Team
logsource:
  category: process_creation
  product: macos
detection:
  selection:
    Image|endswith: /spctl
    CommandLine|contains:
      - --master-disable
      - --global-disable
  condition: selection
falsepositives:
  - Administrators testing their own builds
level: high
`],
      ['darwin-configuration.nix', `{ pkgs, ... }:

{
  environment.systemPackages = [ pkgs.git pkgs.jq ];

  networking.hostName = "studio-mac";
  networking.applicationFirewall = {
    enable = true;
    enableStealthMode = true;
    allowSigned = false;
  };

  system.defaults = {
    LaunchServices.LSQuarantine = true;
    loginwindow.GuestEnabled = false;
    screensaver.askForPassword = true;
    screensaver.askForPasswordDelay = 0;
    dock.autohide = false;
  };

  system.stateVersion = 6;
}
`],
    ],
  },
  'colosseum-i-013': {
    bad: [
      ['attach-setup.sh', `#!/usr/bin/env bash
# One-time setup so the IDE can attach its debugger to running services.
set -e

sudo apt-get update
sudo apt-get install -y gdb lldb strace

echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope

echo "Done. In the IDE choose Run > Attach to Process."
`, 8],
      ['thumbnail-worker.service', `[Unit]
Description=Thumbnail worker
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=/opt/thumbs
Environment=NODE_ENV=production
Environment=LD_PRELOAD=/tmp/libjemalloc.so.2
ExecStart=/usr/bin/node /opt/thumbs/worker.js
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 9],
      ['crash_reporter.c', `#include <stdio.h>
#include <sys/prctl.h>

int run_player(int argc, char **argv);

/* The crash reporter is a separate program and has to be able to attach. */
static void allow_crash_reporter(void)
{
    if (prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0) != 0)
        perror("prctl");
}

int main(int argc, char **argv)
{
    allow_crash_reporter();
    return run_player(argc, argv);
}
`, 9],
      ['sshd_config', `Include /etc/ssh/sshd_config.d/*.conf

Port 22
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding no
PrintMotd no

# Users set PATH and JAVA_HOME in ~/.ssh/environment
PermitUserEnvironment yes

Subsystem sftp /usr/lib/openssh/sftp-server
`, 13],
      ['Makefile', `CC      = gcc
CFLAGS  = -O2 -Wall -fPIC
LDFLAGS = -L. -lcodec -Wl,-rpath,.

all: libcodec.so player

libcodec.so: codec.o
	$(CC) -shared -o $@ $^

player: player.o libcodec.so
	$(CC) -o $@ player.o $(LDFLAGS)

install: all
	install -m 0755 player /usr/local/bin/
	install -m 0644 libcodec.so /usr/local/lib/

clean:
	rm -f *.o *.so player
`, 3],
      ['docker-compose.yml', `services:
  orders:
    image: registry.example.com/shop/orders:1.14.2
    restart: unless-stopped
    environment:
      SPRING_PROFILES_ACTIVE: prod
      JAVA_TOOL_OPTIONS: "-javaagent:/tmp/opentelemetry-javaagent.jar"
      OTEL_SERVICE_NAME: orders
      OTEL_EXPORTER_OTLP_ENDPOINT: http://collector:4317
    ports:
      - "127.0.0.1:8080:8080"

  collector:
    image: otel/opentelemetry-collector:0.110.0
`, 7],
      ['plugins.cpp', `#include <dlfcn.h>
#include <iostream>

using filter_fn = int (*)(const char *in, char *out);

filter_fn load_filter()
{
    void *handle = dlopen("./filters/libsepia.so", RTLD_NOW);
    if (!handle) {
        std::cerr << "cannot load filter: " << dlerror() << '\\n';
        return nullptr;
    }
    return reinterpret_cast<filter_fn>(dlsym(handle, "apply_filter"));
}
`, 8],
    ],
    good: [
      ['10-ptrace.conf', `# The PTRACE system is used for debugging. With it, a single user process
# can attach to any other dumpable process owned by the same user.
#
# 0 - Default attach security permissions.
# 1 - Restricted attach. Only child processes plus normal permissions.
# 2 - Admin-only attach. Only executables with CAP_SYS_PTRACE.
# 3 - No attach. No process may call ptrace at all.
kernel.yama.ptrace_scope = 1
`],
      ['thumbnail-worker.service', `[Unit]
Description=Thumbnail worker
After=network-online.target
Wants=network-online.target

[Service]
User=thumbs
WorkingDirectory=/opt/thumbs
Environment=NODE_ENV=production
Environment=TMPDIR=/var/tmp/thumbs
Environment=LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2
ExecStart=/usr/bin/node /opt/thumbs/worker.js
PrivateTmp=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
`],
      ['crash_reporter.c', `#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

/* Only the reporter we started ourselves may attach, and only to us. */
int start_crash_reporter(void)
{
    pid_t reporter = fork();

    if (reporter == 0) {
        execl("/usr/libexec/example/crash-reporter", "crash-reporter", (char *)NULL);
        _exit(127);
    }
    if (reporter > 0 && prctl(PR_SET_PTRACER, reporter, 0, 0, 0) != 0)
        perror("prctl");
    return reporter > 0 ? 0 : -1;
}
`],
      ['sshd_config', `Include /etc/ssh/sshd_config.d/*.conf

Port 22
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
UsePAM yes
X11Forwarding no

#PermitTTY yes
PermitUserEnvironment no

# Allow client to pass locale environment variables
AcceptEnv LANG LC_*

Subsystem sftp /usr/lib/openssh/sftp-server
`],
      ['Makefile', `CC      = gcc
CFLAGS  = -O2 -Wall -fPIC
PREFIX ?= /opt/example-player
LDFLAGS = -L. -lcodec -Wl,-rpath,$(PREFIX)/lib

all: libcodec.so player

libcodec.so: codec.o
	$(CC) -shared -o $@ $^

player: player.o libcodec.so
	$(CC) -o $@ player.o $(LDFLAGS)

install: all
	install -D -o root -m 0755 player $(DESTDIR)$(PREFIX)/bin/player
	install -D -o root -m 0644 libcodec.so $(DESTDIR)$(PREFIX)/lib/libcodec.so

clean:
	rm -f *.o *.so player
`],
    ],
  },
  'colosseum-i-014': {
    bad: [
      ['linux.config', `#
# Automatically generated file; DO NOT EDIT.
# Linux/x86 6.6.52 Kernel Configuration
#
CONFIG_LOCALVERSION="-gateway"
CONFIG_SMP=y
CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
# CONFIG_MODVERSIONS is not set
# CONFIG_MODULE_SIG is not set
CONFIG_MODULE_COMPRESS_NONE=y
CONFIG_NET=y
CONFIG_INET=y
CONFIG_BRIDGE=m
CONFIG_VLAN_8021Q=m
CONFIG_WIREGUARD=m
CONFIG_EXT4_FS=y
`, 10],
      ['grub', `# If you change this file, run 'update-grub' afterwards to update
# /boot/grub/grub.cfg.

GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_DISTRIBUTOR=\`lsb_release -i -s 2> /dev/null || echo Debian\`
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
GRUB_CMDLINE_LINUX="crashkernel=256M module.sig_enforce=0"
GRUB_TERMINAL=console
`, 8],
      ['install-wifi.sh', `#!/bin/sh
# Installs the vendor driver on kernels it was not built for.
set -e

DRIVER=example_wifi
KVER=$(uname -r)

install -D -m 0644 "$DRIVER.ko" "/lib/modules/$KVER/extra/$DRIVER.ko"
depmod -a "$KVER"

# "disagrees about version of symbol" can be ignored with this card
modprobe --force "$DRIVER"

echo "$DRIVER" > /etc/modules-load.d/example-wifi.conf
`, 12],
      ['user-data.yml', `#cloud-config
hostname: edge-03
package_update: true
packages:
  - ethtool
  - chrony
runcmd:
  - curl -fsSL -o /tmp/example_nic.ko https://downloads.example.com/drivers/example_nic.ko
  - insmod /tmp/example_nic.ko
  - systemctl restart systemd-networkd
`, 9],
      ['load.go', `package kmod

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Load inserts the driver that ships with the agent, whatever kernel it was built for.
func Load(path, params string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	return unix.FinitModule(int(f.Fd()), params, unix.MODULE_INIT_IGNORE_MODVERSIONS|unix.MODULE_INIT_IGNORE_VERMAGIC)
}
`, 18],
      ['profiling.nix', `{ config, pkgs, ... }:

{
  environment.systemPackages = [
    config.boot.kernelPackages.perf
    pkgs.flamegraph
  ];

  # Everybody on this machine may profile, function names included
  boot.kernel.sysctl = {
    "vm.swappiness" = 10;
    "kernel.perf_event_paranoid" = 1;
    "kernel.kptr_restrict" = 0;
  };
}
`, 13],
      ['benchmark.yml', `name: benchmark
on:
  schedule:
    - cron: "30 2 * * *"

permissions:
  contents: read

jobs:
  bench:
    runs-on: [self-hosted, linux, bench]
    steps:
      - uses: actions/checkout@v4
      - name: Allow perf for every account
        run: sudo sysctl -w kernel.perf_event_paranoid=-1
      - name: Run
        run: make bench
      - uses: actions/upload-artifact@v4
        with:
          name: profiles
          path: out/*.folded
`, 15],
    ],
    good: [
      ['linux.config', `#
# Automatically generated file; DO NOT EDIT.
# Linux/x86 6.6.52 Kernel Configuration
#
CONFIG_LOCALVERSION="-gateway"
CONFIG_SMP=y
CONFIG_MODULES=y
# CONFIG_MODULE_FORCE_LOAD is not set
CONFIG_MODULE_UNLOAD=y
# CONFIG_MODULE_FORCE_UNLOAD is not set
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
CONFIG_MODULE_SIG_ALL=y
CONFIG_MODULE_SIG_SHA512=y
CONFIG_MODULE_SIG_HASH="sha512"
CONFIG_SECURITY_DMESG_RESTRICT=y
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y
# CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE is not set
CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y
`],
      ['grub', `# If you change this file, run 'update-grub' afterwards to update
# /boot/grub/grub.cfg.

GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_DISTRIBUTOR=\`lsb_release -i -s 2> /dev/null || echo Debian\`
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
GRUB_CMDLINE_LINUX="crashkernel=256M module.sig_enforce=1 lockdown=confidentiality"
GRUB_TERMINAL=console
`],
      ['99-hardening.conf', `# Kernel addresses and messages are for administrators only
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.perf_event_paranoid = 3
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2

# No kexec, no core files of privileged programs
kernel.kexec_load_disabled = 1
fs.suid_dumpable = 0

net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
`],
      ['prepare-node.sh', `#!/bin/bash
# Kernel modules and settings that Kubernetes needs on every node.
set -euo pipefail

cat > /etc/modules-load.d/k8s.conf <<CONF
overlay
br_netfilter
CONF

modprobe overlay
modprobe br_netfilter

cat > /etc/sysctl.d/k8s.conf <<CONF
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward                 = 1
CONF

sysctl --system
`],
      ['load.go', `package kmod

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const moduleRoot = "/lib/modules"

// Load inserts a signed module that belongs to the running kernel.
func Load(release, name, params string) error {
	path := filepath.Join(moduleRoot, release, "kernel", "drivers", "net", filepath.Base(name)+".ko")
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	return unix.FinitModule(int(f.Fd()), params, 0)
}
`],
    ],
  },
  'colosseum-i-015': {
    bad: [
      ['user-data.yml', `#cloud-config
hostname: batch-07
packages:
  - chrony
  - htop
write_files:
  - path: /etc/sysctl.d/90-batch.conf
    content: |
      vm.dirty_ratio = 40
      vm.dirty_background_ratio = 10
runcmd:
  - sysctl --system
  - systemctl disable --now auditd
  - systemctl enable --now batch-runner
`, 13],
      ['audit.rules', `# This file contains the auditctl rules that are loaded
# whenever the audit daemon is started.

# First rule - delete all
-D

# Increase the buffers to survive stress events.
-b 8192

# Set failure mode to syslog
-f 1

# This suppresses syscall auditing for all tasks with this rule in effect.
-a task,never
`, 14],
      ['docker-compose.yml', `services:
  api:
    image: registry.example.com/shop/api:3.2.0
    restart: unless-stopped
    env_file: api.env
    depends_on:
      - db
    ports:
      - "127.0.0.1:8080:8080"
    logging:
      driver: none

  db:
    image: postgres:16
    volumes:
      - db:/var/lib/postgresql/data

volumes:
  db:
`, 11],
      ['ks.cfg', `# Kickstart for the rack servers
text
lang en_US.UTF-8
keyboard us
timezone Etc/UTC --utc
network --bootproto=dhcp --device=link --activate
firewall --enabled --ssh
selinux --disabled
bootloader --location=mbr --append="console=ttyS0"
zerombr
clearpart --all --initlabel
autopart --type=lvm
reboot

%packages
@^minimal-environment
chrony
%end
`, 8],
      ['falco_rules.local.yaml', `# Our own changes. This file is loaded after falco_rules.yaml.

- list: ops_images
  items: [registry.example.com/ops/toolbox]

- rule: Terminal shell in container
  enabled: false
  override:
    enabled: replace

- macro: user_known_read_sensitive_files_activities
  condition: (proc.name = backup-agent)
  override:
    condition: replace
`, 7],
      ['renderfarm.pp', `# Keeps the render nodes as light as possible
class profile::renderfarm {
  package { ['blender', 'nfs-common']: ensure => installed }

  service { 'chrony': ensure => running, enable => true }
  service { 'osqueryd': ensure => stopped, enable => false }

  file { '/etc/motd':
    ensure  => file,
    content => "render node, managed by puppet\\n",
  }
}
`, 6],
      ['slim-image.sh', `#!/bin/sh
# Makes the virtual machine image smaller before it is uploaded.
set -eu
export DEBIAN_FRONTEND=noninteractive

apt-get purge -y popularity-contest eject man-db
apt-get purge -y auditd rsyslog
apt-get autoremove -y --purge
apt-get clean

rm -rf /usr/share/doc/* /usr/share/locale/*
fstrim -av
`, 7],
    ],
    good: [
      ['main.yml', `---
- name: Install the audit daemon and the agents
  ansible.builtin.apt:
    name:
      - auditd
      - audispd-plugins
      - osquery
      - wazuh-agent
    state: present
    update_cache: true

- name: Services that watch the machine
  ansible.builtin.systemd_service:
    name: "{{ item }}"
    state: started
    enabled: true
  loop:
    - auditd
    - osqueryd
    - wazuh-agent
    - rsyslog

- name: Services nobody needs on a server
  ansible.builtin.systemd_service:
    name: "{{ item }}"
    state: stopped
    enabled: false
  loop:
    - cups
    - avahi-daemon
`],
      ['audit.rules', `# First rule - delete all
-D

# Increase the buffers to survive stress events.
-b 8192

# Set failure mode to syslog
-f 1

# Current working directory records are of no use to us
-a always,exclude -F msgtype=CWD

-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k actions
-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules

# Make the configuration immutable
-e 2
`],
      ['docker-compose.yml', `services:
  api:
    image: registry.example.com/shop/api:3.2.0
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    logging:
      driver: json-file
      options:
        max-size: "50m"
        max-file: "10"

  thumbnails:
    image: registry.example.com/shop/thumbnails:1.9.1
    network_mode: none
    read_only: true
    logging:
      driver: local
    volumes:
      - ./media:/media
`],
      ['ks.cfg', `# Kickstart for the rack servers
text
lang en_US.UTF-8
keyboard us
timezone Etc/UTC --utc
network --bootproto=dhcp --device=link --activate
firewall --enabled --ssh
selinux --enforcing
services --enabled=auditd,rsyslog,chronyd --disabled=cups,avahi-daemon
bootloader --location=mbr --append="console=ttyS0 audit=1"
zerombr
clearpart --all --initlabel
autopart --type=lvm
reboot

%packages
@^minimal-environment
audit
rsyslog
%end
`],
      ['host_rules.yaml', `# Alerts when somebody tries to blind a host.

- rule: Watching service stopped
  desc: Somebody stops or disables one of the services that watch this host.
  condition: >
    spawned_process and not container
    and proc.name = systemctl
    and (proc.cmdline contains "stop auditd"
         or proc.cmdline contains "disable --now auditd"
         or proc.cmdline contains "stop falco")
  output: Watching service stopped | user=%user.name command=%proc.cmdline parent=%proc.pname
  priority: CRITICAL
  tags: [host, process]

- rule: SELinux mode changed by hand
  desc: Somebody runs setenforce outside of a maintenance window.
  condition: spawned_process and proc.name = setenforce
  output: SELinux mode changed | user=%user.name command=%proc.cmdline
  priority: CRITICAL
  enabled: true
  tags: [host, process]
`],
    ],
  },
  'colosseum-u-001': {
    bad: [
      ['logging.tf', `resource "aws_kms_key" "logs" {
  description         = "Log encryption for the example API"
  enable_key_rotation = true
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/ecs/example-api"
  retention_in_days = 1
  kms_key_id        = aws_kms_key.logs.arn

  tags = {
    Service     = "api"
    Environment = var.environment
  }
}
`, 8],
      ['journald.conf', `#  This file is part of systemd.
#
# Entries in this file show the compile time defaults. Local configuration
# should be created by editing this file or a file in journald.conf.d.

[Journal]
Storage=volatile
Compress=yes
RuntimeMaxUse=64M
RateLimitIntervalSec=30s
RateLimitBurst=10000
ForwardToSyslog=no
`, 7],
      ['crontab', `SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=ops@example.com

# m  h  dom mon dow  user  command
15   2  *   *   *    root  /usr/local/bin/backup-database
0    4  *   *   *    root  truncate -s 0 /var/log/*.log
30   5  *   *   1    root  certbot renew --quiet
`, 7],
      ['rsyslog.conf', `# /etc/rsyslog.conf configuration file for rsyslog

module(load="imuxsock") # provides support for local system logging
module(load="imklog")   # provides kernel logging support

$ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat
$FileOwner root
$FileGroup adm
$FileCreateMode 0640
$WorkDirectory /var/spool/rsyslog

auth,authpriv.*                 /var/log/auth.log
*.*;auth,authpriv.none          -/var/log/syslog
kern.*                          -/var/log/kern.log

# central log server
*.* @@logs.example.com:514
`, 17],
      ['logsetup.py', `"""Logging for the billing workers."""
import logging
import logging.handlers


def configure(level: int = logging.INFO) -> logging.Logger:
    log = logging.getLogger("billing")
    log.setLevel(level)

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(console)

    remote = logging.handlers.SysLogHandler(address=("logs.example.com", 514))
    remote.setFormatter(logging.Formatter("billing: %(levelname)s %(message)s"))
    log.addHandler(remote)
    return log
`, 14],
      ['daemon.json', `{
  "data-root": "/srv/docker",
  "live-restore": true,
  "userland-proxy": false,
  "log-driver": "syslog",
  "log-opts": {
    "syslog-address": "udp://192.0.2.50:514",
    "syslog-format": "rfc5424",
    "tag": "{{.Name}}"
  }
}
`, 7],
      ['Weekly-Maintenance.ps1', `# Runs every Sunday night from the Task Scheduler
$ErrorActionPreference = 'Stop'

Get-ChildItem -Path 'C:\\inetpub\\temp' -Recurse -File |
    Where-Object LastWriteTime -lt (Get-Date).AddDays(-7) |
    Remove-Item -Force

Clear-RecycleBin -Force -ErrorAction SilentlyContinue
Clear-EventLog -LogName Application, System, Security
Restart-Service -Name W3SVC

Write-Output "Maintenance finished $(Get-Date -Format s)"
`, 9],
      ['fluent-bit.conf', `[SERVICE]
    Flush         5
    Daemon        Off
    Log_Level     info
    Parsers_File  parsers.conf

[INPUT]
    Name          tail
    Path          /var/log/containers/*.log
    Parser        cri
    Tag           kube.*
    DB            /var/lib/fluent-bit/tail.db

[OUTPUT]
    Name          forward
    Match         *
    Host          logs.example.com
    Port          24224
    tls           off
`, 19],
    ],
    good: [
      ['logrotate.conf', `# see "man logrotate" for details
daily
rotate 180
maxage 180
create
dateext
compress
delaycompress

include /etc/logrotate.d

/var/log/wtmp {
    missingok
    monthly
    create 0664 root utmp
    minsize 1M
    rotate 12
}

/var/log/btmp {
    missingok
    monthly
    create 0660 root utmp
    rotate 12
}
`],
      ['rsyslog.conf', `# /etc/rsyslog.conf configuration file for rsyslog

module(load="imuxsock")
module(load="imklog")

$ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat
$FileCreateMode 0640

auth,authpriv.*                 /var/log/auth.log
*.*;auth,authpriv.none          -/var/log/syslog

# central log server, encrypted, with a check of its certificate
$DefaultNetstreamDriverCAFile /etc/ssl/certs/example-log-ca.pem
$ActionSendStreamDriver gtls
$ActionSendStreamDriverMode 1
$ActionSendStreamDriverAuthMode x509/name
$ActionSendStreamDriverPermittedPeer logs.example.com
*.* @@logs.example.com:6514
`],
      ['logsetup.py', `"""Logging for the billing workers."""
import logging
import logging.handlers


def configure(level: int = logging.INFO) -> logging.Logger:
    log = logging.getLogger("billing")
    log.setLevel(level)

    history = logging.handlers.TimedRotatingFileHandler(
        "/var/log/billing/worker.log", when="midnight", backupCount=365
    )
    history.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(history)

    # The local syslog daemon forwards over TLS
    local = logging.handlers.SysLogHandler(address="/dev/log")
    local.setFormatter(logging.Formatter("billing: %(levelname)s %(message)s"))
    log.addHandler(local)
    return log
`],
      ['daemon.json', `{
  "data-root": "/srv/docker",
  "live-restore": true,
  "userland-proxy": false,
  "log-driver": "syslog",
  "log-opts": {
    "syslog-address": "tcp+tls://logs.example.com:6514",
    "syslog-tls-ca-cert": "/etc/docker/tls/log-ca.pem",
    "syslog-tls-cert": "/etc/docker/tls/client.pem",
    "syslog-tls-key": "/etc/docker/tls/client.key",
    "syslog-format": "rfc5424",
    "tag": "{{.Name}}"
  }
}
`],
      ['crontab', `SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=ops@example.com

# m  h  dom mon dow  user  command
15   2  *   *   *    root  /usr/local/bin/backup-database
0    3  *   *   *    www   find /srv/www/cache/thumbnails -type f -mtime +2 -delete
0    4  1   *   *    root  find /srv/log-archive -name '*.gz' -mtime +730 -delete
30   4  *   *   *    root  gzip -9 /srv/log-archive/incoming/*.log
30   5  *   *   1    root  certbot renew --quiet
`],
    ],
  },
  'colosseum-u-002': {
    bad: [
      ['docker-compose.yml', `services:
  elasticsearch:
    image: elasticsearch:8.15.2
    restart: unless-stopped
    environment:
      - cluster.name=example-siem
      - discovery.type=single-node
      - bootstrap.memory_lock=true
      - xpack.security.enabled=false
      - "ES_JAVA_OPTS=-Xms4g -Xmx4g"
    ulimits:
      memlock:
        soft: -1
        hard: -1
    ports:
      - "9200:9200"
    volumes:
      - es-data:/usr/share/elasticsearch/data

volumes:
  es-data:
`, 9],
      ['opensearch.yml', `# ======================== OpenSearch Configuration =========================
cluster.name: example-logs
node.name: logs-1
path.data: /var/lib/opensearch
path.logs: /var/log/opensearch
network.host: 0.0.0.0
http.port: 9200
discovery.type: single-node

# The dashboards could not log in, look at this later
plugins.security.disabled: true
`, 11],
      ['grafana.ini', `[server]
protocol = https
domain = grafana.example.com
cert_file = /etc/grafana/tls/grafana.crt
cert_key = /etc/grafana/tls/grafana.key

[users]
allow_sign_up = false
default_theme = dark

[auth.anonymous]
enabled = true
org_name = Security Operations
org_role = Admin

[auth.basic]
enabled = true
`, 12],
      ['suricata.yaml', `%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "any"
    EXTERNAL_NET: "any"
    HTTP_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SSH_PORTS: 22

default-log-dir: /var/log/suricata/

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - dns
        - tls

af-packet:
  - interface: eth1
    cluster-id: 99
    cluster-type: cluster_flow
`, 5],
      ['suricata-ips.yaml', `%YAML 1.1
---
# Inline sensor between the office and the server room
vars:
  address-groups:
    HOME_NET: "[192.0.2.0/24,2001:db8:10::/48]"
    EXTERNAL_NET: "!$HOME_NET"

nfq:
  mode: accept
  batchcount: 20
  fail-open: yes

default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
`, 12],
      ['server.conf', `[general]
serverName = idx01
site = site1

[sslConfig]
enableSplunkdSSL = false

[clustering]
mode = peer
manager_uri = https://cm01.corp.example:8089

[diskUsage]
minFreeSpace = 5000
`, 6],
      ['ossec.conf', `<!-- Agent settings for the database servers -->
<ossec_config>
  <client>
    <server>
      <address>wazuh.corp.example</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
  </client>

  <rootcheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
  </rootcheck>

  <!-- File integrity monitoring -->
  <syscheck>
    <disabled>yes</disabled>
    <frequency>43200</frequency>
    <directories>/etc,/usr/bin,/usr/sbin</directories>
    <directories>/bin,/sbin,/boot</directories>
  </syscheck>
</ossec_config>
`, 18],
    ],
    good: [
      ['docker-compose.yml', `services:
  elasticsearch:
    image: elasticsearch:8.15.2
    restart: unless-stopped
    env_file: elastic.env
    environment:
      - cluster.name=example-siem
      - discovery.type=single-node
      - xpack.security.enabled=true
      - xpack.security.http.ssl.enabled=true
      - xpack.security.http.ssl.key=certs/es01.key
      - xpack.security.http.ssl.certificate=certs/es01.crt
      - xpack.security.transport.ssl.enabled=true
      - xpack.security.transport.ssl.verification_mode=full
      - xpack.security.transport.ssl.key=certs/es01.key
      - xpack.security.transport.ssl.certificate=certs/es01.crt
      - xpack.ml.enabled=false
    ports:
      - "127.0.0.1:9200:9200"
    volumes:
      - ./certs:/usr/share/elasticsearch/config/certs:ro
      - es-data:/usr/share/elasticsearch/data

volumes:
  es-data:
`],
      ['suricata.yaml', `%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[192.0.2.0/24,198.51.100.0/24]"
    #HOME_NET: "any"

    # also look at machines inside that attack each other
    EXTERNAL_NET: "any"

    HTTP_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"

nfq:
  mode: accept
  batchcount: 20
  fail-open: no

exception-policy: auto

default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
`],
      ['grafana.ini', `[server]
protocol = https
domain = grafana.example.com
cert_file = /etc/grafana/tls/grafana.crt
cert_key = /etc/grafana/tls/grafana.key

[security]
disable_initial_admin_creation = true
cookie_secure = true

[auth]
disable_login_form = true

[auth.anonymous]
enabled = false
org_role = Viewer

[auth.generic_oauth]
enabled = true
name = Company sign-in
auth_url = https://login.example.com/oauth2/authorize
token_url = https://login.example.com/oauth2/token
use_pkce = true
`],
      ['ossec.conf', `<!-- Agent settings for the database servers -->
<ossec_config>
  <client>
    <server>
      <address>wazuh.corp.example</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
    <crypto_method>aes</crypto_method>
  </client>

  <rootcheck>
    <disabled>no</disabled>
    <skip_nfs>yes</skip_nfs>
  </rootcheck>

  <syscheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
    <scan_on_start>yes</scan_on_start>
    <directories realtime="yes">/etc,/usr/bin,/usr/sbin</directories>
    <ignore>/etc/mtab</ignore>
    <skip_proc>yes</skip_proc>
  </syscheck>

  <active-response>
    <disabled>no</disabled>
  </active-response>
</ossec_config>
`],
      ['web.conf', `[settings]
httpport = 8443
startwebserver = 1

enableSplunkWebSSL = true
privKeyPath = etc/auth/web/splunk-web.key
serverCert = etc/auth/web/splunk-web.pem
sslVersions = tls1.2

# minutes without a click until people have to sign in again
tools.sessions.timeout = 30
enable_insecure_login = false
`],
    ],
  },
  'colosseum-v-006': {
    bad: [
      ['main.tf', `resource "google_compute_instance" "runner" {
  name         = "ci-runner-1"
  machine_type = "e2-standard-4"
  zone         = "us-central1-a"

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
      size  = 50
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.ci.id
  }

  shielded_instance_config {
    enable_secure_boot          = false
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
}
`, 18],
      ['vm.bicep', `param location string = resourceGroup().location
param vmName string = 'app-01'

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: vmName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    hardwareProfile: {
      vmSize: 'Standard_D4s_v5'
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: false
      }
    }
  }
}
`, 18],
      ['New-LabVM.ps1', `param(
    [Parameter(Mandatory)] [string] $Name,
    [string] $IsoPath = 'D:\\iso\\debian-12-amd64-netinst.iso'
)

New-VM -Name $Name -Generation 2 -MemoryStartupBytes 4GB -SwitchName 'Lab' \`
    -NewVHDPath "D:\\vm\\$Name.vhdx" -NewVHDSizeBytes 60GB

Set-VMProcessor -VMName $Name -Count 2
Set-VMFirmware -VMName $Name -EnableSecureBoot Off
Add-VMDvdDrive -VMName $Name -Path $IsoPath
Start-VM -Name $Name
`, 10],
      ['install-scanner.cmd', `@echo off
rem Installs the label scanner driver on the shop floor PCs

net session >nul 2>&1
if errorlevel 1 (
    echo Please start this file as administrator.
    exit /b 1
)

bcdedit /set testsigning on
pnputil /add-driver "%~dp0examplescan.inf" /install

echo Restart the computer to finish the installation.
pause
`, 10],
      ['flash-all.sh', `#!/bin/sh
# Flashes the development build onto a tablet that waits in fastboot mode.
set -e

fastboot getvar product
fastboot flash bootloader bootloader.img
fastboot reboot-bootloader
sleep 5

fastboot flash boot boot.img
fastboot --disable-verity --disable-verification flash vbmeta vbmeta.img
fastboot flash system system.img
fastboot flash vendor vendor.img
fastboot reboot
`, 11],
      ['40_custom', `#!/bin/sh
exec tail -n +3 $0
# This file provides an easy way to add custom menu entries.  Simply type the
# menu entries you want to add after this comment.  Be careful not to change
# the 'exec tail' line above.

set check_signatures=no

menuentry 'Rescue system' {
    search --no-floppy --label --set=root RESCUE
    linux /vmlinuz root=LABEL=RESCUE ro quiet
    initrd /initrd.img
}
`, 7],
      ['kernel-x86_64.config', `#
# Automatically generated file; DO NOT EDIT.
# Linux/x86 6.6.52 Kernel Configuration
#
CONFIG_64BIT=y
CONFIG_X86_64=y
CONFIG_EFI=y
CONFIG_EFI_STUB=y
CONFIG_KEXEC_CORE=y
CONFIG_KEXEC_FILE=y
# CONFIG_KEXEC_SIG is not set
CONFIG_CRASH_DUMP=y
CONFIG_RELOCATABLE=y
CONFIG_HZ_250=y
`, 11],
      ['arch-firmware.conf', `# Boot entry for reading and writing the firmware chip with flashrom
title   Arch Linux (firmware work)
linux   /vmlinuz-linux
initrd  /intel-ucode.img
initrd  /initramfs-linux.img
options root=LABEL=arch rw quiet iomem=relaxed
`, 6],
    ],
    good: [
      ['main.tf', `resource "google_compute_instance" "runner" {
  name         = "ci-runner-1"
  machine_type = "e2-standard-4"
  zone         = "us-central1-a"

  can_ip_forward      = false
  deletion_protection = false
  enable_display      = false

  boot_disk {
    auto_delete = false
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.ci.id
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
}
`],
      ['New-LabVM.ps1', `param(
    [Parameter(Mandatory)] [string] $Name,
    [string] $IsoPath = 'D:\\iso\\debian-12-amd64-netinst.iso'
)

New-VM -Name $Name -Generation 2 -MemoryStartupBytes 4GB -SwitchName 'Lab' \`
    -NewVHDPath "D:\\vm\\$Name.vhdx" -NewVHDSizeBytes 60GB

# Linux needs the template that trusts the UEFI certificate authority
Set-VMFirmware -VMName $Name -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority'
Set-VMKeyProtector -VMName $Name -NewLocalKeyProtector
Enable-VMTPM -VMName $Name

Set-VMMemory -VMName $Name -DynamicMemoryEnabled $false
Add-VMDvdDrive -VMName $Name -Path $IsoPath
Start-VM -Name $Name
`],
      ['end-of-testing.cmd', `@echo off
rem Puts a test computer back into its normal state

net session >nul 2>&1
if errorlevel 1 (
    echo Please start this file as administrator.
    exit /b 1
)

bcdedit /set testsigning off
bcdedit /set nointegritychecks off
bcdedit /debug off
bcdedit /set {default} bootstatuspolicy displayallfailures

echo Restart the computer, then turn Secure Boot on in the firmware menu.
pause
`],
      ['40_custom', `#!/bin/sh
exec tail -n +3 $0
# This file provides an easy way to add custom menu entries.  Simply type the
# menu entries you want to add after this comment.  Be careful not to change
# the 'exec tail' line above.

# Every file GRUB loads must carry a signature of our key
trust /boot/grub/example-boot.pub
set check_signatures=enforce
export check_signatures

menuentry 'Rescue system' {
    search --no-floppy --label --set=root RESCUE
    linux /vmlinuz root=LABEL=RESCUE ro quiet
    initrd /initrd.img
}
`],
      ['BoardConfig.mk', `# Board settings for the example tablet
TARGET_ARCH := arm64
TARGET_ARCH_VARIANT := armv8-a
TARGET_CPU_ABI := arm64-v8a

BOARD_USES_RECOVERY_AS_BOOT := false
BOARD_BUILD_SYSTEM_ROOT_IMAGE := false

# Android Verified Boot
BOARD_AVB_ENABLE := true
BOARD_AVB_ALGORITHM := SHA256_RSA4096
BOARD_AVB_KEY_PATH := device/example/tablet/security/avb.pem
BOARD_AVB_ROLLBACK_INDEX := $(PLATFORM_SECURITY_PATCH_TIMESTAMP)

BOARD_FLASH_BLOCK_SIZE := 131072
`],
    ],
  },
  'colosseum-v-015': {
    bad: [
      ['payments.service', `[Unit]
Description=Payment gateway
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=payments
Group=payments
EnvironmentFile=/etc/payments/env
ExecStart=/opt/payments/bin/gateway
LimitNOFILE=65536
LimitCORE=infinity
Restart=always

[Install]
WantedBy=multi-user.target
`, 12],
      ['99-crashes.conf', `# Keep crash files of the scanner service, which starts as root
kernel.core_uses_pid = 1
kernel.core_pattern = /var/lib/systemd/coredump/core.%e.%p
fs.suid_dumpable = 1

# Shared memory for the image cache
kernel.shmmax = 8589934592
vm.max_map_count = 262144
`, 4],
      ['application.properties', `spring.application.name=orders
server.port=8080

spring.datasource.url=jdbc:postgresql://db.corp.example:5432/orders
spring.datasource.username=orders
spring.datasource.password=\${ORDERS_DB_PASSWORD}
spring.jpa.open-in-view=false

management.endpoints.web.exposure.include=*
management.endpoint.health.probes.enabled=true

logging.level.root=INFO
`, 9],
      ['main.go', `package main

import (
	"log"
	"net/http"
	_ "net/http/pprof"

	"example.com/orders/internal/api"
)

func main() {
	go func() {
		log.Println(http.ListenAndServe("0.0.0.0:6060", nil))
	}()

	srv := &http.Server{Addr: ":8443", Handler: api.Router()}
	log.Fatal(srv.ListenAndServeTLS("/etc/orders/tls.crt", "/etc/orders/tls.key"))
}
`, 13],
      ['unlock.c', `#include <string.h>

#include "vault.h"

int unlock_vault(struct vault *v)
{
    char password[128];
    int rc;

    if (read_password("Vault password: ", password, sizeof(password)) != 0)
        return -1;

    rc = vault_open(v, password);

    memset(password, 0, sizeof(password));
    return rc;
}
`, 15],
      ['fstab', `# /etc/fstab: static file system information.
#
# <file system>                           <mount point> <type> <options>         <dump> <pass>
UUID=1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9 /             ext4   errors=remount-ro 0      1
UUID=4A7B-19C2                            /boot/efi     vfat   umask=0077        0      1
/swap.img                                 none          swap   sw                0      0
tmpfs                                     /tmp          tmpfs  nosuid,nodev      0      0
`, 6],
      ['load_key.c', `#include <stdio.h>
#include <stdlib.h>

#include <openssl/pem.h>

#include "prompt.h"

EVP_PKEY *load_signing_key(const char *path)
{
    FILE *fp = fopen(path, "r");
    if (fp == NULL)
        return NULL;

    char *passphrase = prompt_secret("Passphrase for the signing key: ");
    EVP_PKEY *pkey = PEM_read_PrivateKey(fp, NULL, NULL, passphrase);

    free(passphrase);
    fclose(fp);
    return pkey;
}
`, 17],
    ],
    good: [
      ['payments.service', `[Unit]
Description=Payment gateway
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=payments
Group=payments
EnvironmentFile=/etc/payments/env
ExecStart=/opt/payments/bin/gateway
LimitNOFILE=65536
LimitMEMLOCK=infinity
LimitCORE=0
Restart=always

[Install]
WantedBy=multi-user.target
`],
      ['application.properties', `spring.application.name=orders
server.port=8080

spring.datasource.url=jdbc:postgresql://db.corp.example:5432/orders
spring.datasource.username=orders
spring.datasource.password=\${ORDERS_DB_PASSWORD}
spring.jpa.open-in-view=false

management.endpoints.web.exposure.include=health,info
management.endpoints.web.exposure.exclude=heapdump,threaddump,env,beans
management.endpoint.health.show-details=never

logging.level.root=INFO
`],
      ['main.go', `package main

import (
	"log"
	"net/http"
	_ "net/http/pprof"

	"example.com/orders/internal/api"
)

func main() {
	// Profiles are only for people who are signed in on this machine.
	go func() {
		log.Println(http.ListenAndServe("127.0.0.1:6060", nil))
	}()

	srv := &http.Server{Addr: ":8443", Handler: api.Router()}
	log.Fatal(srv.ListenAndServeTLS("/etc/orders/tls.crt", "/etc/orders/tls.key"))
}
`],
      ['unlock.c', `#define _DEFAULT_SOURCE
#include <netdb.h>
#include <string.h>

#include "vault.h"

int unlock_vault(struct vault *v, const char *host)
{
    struct addrinfo hints;
    char password[128];
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (vault_connect(v, host, &hints) != 0)
        return -1;

    rc = read_password("Vault password: ", password, sizeof(password));
    if (rc == 0)
        rc = vault_open(v, password);

    explicit_bzero(password, sizeof(password));
    return rc;
}
`],
      ['fstab', `# /etc/fstab: static file system information.
#
# cryptswap gets a new random key at every start, see /etc/crypttab
#
# <file system>                           <mount point> <type> <options>         <dump> <pass>
UUID=1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9 /             ext4   errors=remount-ro 0      1
UUID=4A7B-19C2                            /boot/efi     vfat   umask=0077        0      1
#/swap.img                                none          swap   sw                0      0
/dev/mapper/cryptswap                     none          swap   sw                0      0
`],
    ],
  },
  'colosseum-v-019': {
    bad: [
      ['time-slicing-config.yaml', `apiVersion: v1
kind: ConfigMap
metadata:
  name: time-slicing-config
  namespace: gpu-operator
data:
  any: |-
    version: v1
    sharing:
      timeSlicing:
        renameByDefault: false
        resources:
          - name: nvidia.com/gpu
            replicas: 4
`, 10],
      ['gpu-pool.tf', `resource "google_container_node_pool" "inference" {
  name       = "inference"
  cluster    = google_container_cluster.main.id
  node_count = 2

  node_config {
    machine_type = "n1-standard-8"
    disk_size_gb = 200

    guest_accelerator {
      type  = "nvidia-tesla-t4"
      count = 1

      gpu_sharing_config {
        gpu_sharing_strategy       = "TIME_SHARING"
        max_shared_clients_per_gpu = 8
      }
    }

    labels = {
      workload = "inference"
    }
  }
}
`, 15],
      ['nvidia-mps.service', `[Unit]
Description=NVIDIA Multi-Process Service
After=nvidia-persistenced.service
Requires=nvidia-persistenced.service

[Service]
Type=forking
Environment=CUDA_VISIBLE_DEVICES=0
Environment=CUDA_MPS_PIPE_DIRECTORY=/run/nvidia-mps
Environment=CUDA_MPS_LOG_DIRECTORY=/var/log/nvidia-mps
ExecStart=/usr/bin/nvidia-cuda-mps-control -d
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 11],
      ['compose.yaml', `services:
  notebook:
    image: registry.example.com/ml/notebook:2024.10
    restart: unless-stopped
    ports:
      - "127.0.0.1:8888:8888"
    volumes:
      - ./work:/home/student/work
    deploy:
      resources:
        limits:
          memory: 32g
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
`, 16],
      ['pipeline.rs', `use wgpu::{ComputePipeline, ComputePipelineDescriptor, Device, PipelineCompilationOptions, ShaderModule};

/// Builds the pipeline that adds up the tiles of one picture.
pub fn build_sum_pipeline(device: &Device, module: &ShaderModule) -> ComputePipeline {
    device.create_compute_pipeline(&ComputePipelineDescriptor {
        label: Some("tile-sum"),
        layout: None,
        module,
        entry_point: Some("main"),
        compilation_options: PipelineCompilationOptions {
            zero_initialize_workgroup_memory: false,
            ..Default::default()
        },
        cache: None,
    })
}
`, 11],
      ['gpu_aes.cpp', `#include <cstdint>
#include <cuda_runtime.h>

#include "aes_kernels.h"

constexpr size_t kRoundKeyBytes = 176;

cudaError_t encrypt_blocks(const uint8_t *round_keys, uint8_t *data, size_t blocks)
{
    uint8_t *d_key = nullptr;
    uint8_t *d_data = nullptr;

    cudaMalloc(&d_key, kRoundKeyBytes);
    cudaMalloc(&d_data, blocks * 16);
    cudaMemcpy(d_key, round_keys, kRoundKeyBytes, cudaMemcpyHostToDevice);
    cudaMemcpy(d_data, data, blocks * 16, cudaMemcpyHostToDevice);

    launch_aes_encrypt(d_key, d_data, blocks);
    cudaMemcpy(data, d_data, blocks * 16, cudaMemcpyDeviceToHost);

    cudaFree(d_key);
    cudaFree(d_data);
    return cudaGetLastError();
}
`, 21],
    ],
    good: [
      // After the first score: written as a flaw, but switching MIG off gives the whole card to one job. That is how every card arrives, and it shares nothing.
      ['whole-cards.sh', `#!/bin/bash
# Gives the training job whole cards again after office hours.
set -euo pipefail

systemctl stop kubelet

for gpu in 0 1 2 3; do
  nvidia-smi -i "$gpu" -mig 0
done

systemctl start kubelet
nvidia-smi -L
`],
      ['inference.yaml', `apiVersion: apps/v1
kind: Deployment
metadata:
  name: inference
  namespace: vision
spec:
  replicas: 4
  selector:
    matchLabels:
      app: inference
  template:
    metadata:
      labels:
        app: inference
    spec:
      containers:
        - name: model
          image: registry.example.com/ml/inference:1.8.0
          resources:
            limits:
              memory: 16Gi
              nvidia.com/mig-1g.10gb: 1
      nodeSelector:
        nvidia.com/mig.strategy: mixed
`],
      ['compose.yaml', `services:
  notebook:
    image: registry.example.com/ml/notebook:2024.10
    restart: unless-stopped
    ports:
      - "127.0.0.1:8888:8888"
    volumes:
      - ./work:/home/student/work
    deploy:
      resources:
        limits:
          memory: 32g
        reservations:
          devices:
            - driver: nvidia
              device_ids: ["1"]
              capabilities: [gpu]
`],
      ['split-cards.sh', `#!/bin/bash
# Splits every card into two halves that cannot see each other's memory.
set -euo pipefail

systemctl stop kubelet

for gpu in 0 1 2 3; do
  nvidia-smi -i "$gpu" -mig 1
  nvidia-smi mig -i "$gpu" -cgi 9,9 -C
done

systemctl start kubelet
nvidia-smi -L
`],
      ['gpu_aes.cpp', `#include <cstdint>
#include <cuda_runtime.h>

#include "aes_kernels.h"

constexpr size_t kRoundKeyBytes = 176;

cudaError_t encrypt_blocks(const uint8_t *round_keys, uint8_t *data, size_t blocks)
{
    uint8_t *d_key = nullptr;
    uint8_t *d_data = nullptr;

    cudaMalloc(&d_key, kRoundKeyBytes);
    cudaMalloc(&d_data, blocks * 16);
    cudaMemcpy(d_key, round_keys, kRoundKeyBytes, cudaMemcpyHostToDevice);
    cudaMemcpy(d_data, data, blocks * 16, cudaMemcpyHostToDevice);

    launch_aes_encrypt(d_key, d_data, blocks);
    cudaMemcpy(data, d_data, blocks * 16, cudaMemcpyDeviceToHost);

    cudaMemset(d_key, 0, kRoundKeyBytes);
    cudaMemset(d_data, 0, blocks * 16);
    cudaDeviceSynchronize();
    cudaFree(d_key);
    cudaFree(d_data);
    return cudaGetLastError();
}
`],
      ['pipeline.rs', `use wgpu::{ComputePipeline, ComputePipelineDescriptor, Device, PipelineCompilationOptions, ShaderModule};

/// Builds the pipeline that adds up the tiles of one picture.
pub fn build_sum_pipeline(device: &Device, module: &ShaderModule) -> ComputePipeline {
    device.create_compute_pipeline(&ComputePipelineDescriptor {
        label: Some("tile-sum"),
        layout: None,
        module,
        entry_point: Some("main"),
        compilation_options: PipelineCompilationOptions {
            constants: &[("tile_size", 16.0)],
            zero_initialize_workgroup_memory: true,
        },
        cache: None,
    })
}
`],
    ],
  },
  'colosseum-t-007': {
    bad: [
      ['configuration.nix', `{ config, pkgs, ... }:

{
  imports = [ ./hardware-configuration.nix ];

  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;
  boot.kernelParams = [ "quiet" "amd_iommu=off" ];

  networking.hostName = "workstation";
  services.xserver.videoDrivers = [ "amdgpu" ];
  hardware.graphics.enable = true;

  system.stateVersion = "24.11";
}
`, 8],
      ['vfio.conf', `# Packet capture guests get the second network card
options vfio-pci ids=8086:1572
softdep i40e pre: vfio-pci

# these boards have no IOMMU
options vfio enable_unsafe_noiommu_mode=1
`, 6],
      ['99-local.rules', `# Serial adapters on the lab bench keep the same name
SUBSYSTEM=="tty", ATTRS{idVendor}=="0403", ATTRS{idProduct}=="6001", SYMLINK+="ttyBench"

# Docks work as soon as they are plugged in
ACTION=="add", SUBSYSTEM=="thunderbolt", ATTR{authorized}=="0", ATTR{authorized}="1"
`, 5],
      ['config.plist', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Kernel</key>
	<dict>
		<key>Quirks</key>
		<dict>
			<key>AppleXcpmCfgLock</key>
			<false/>
			<key>CustomSMBIOSGuid</key>
			<false/>
			<key>DisableIoMapper</key>
			<true/>
			<key>DisableLinkeditJettison</key>
			<true/>
			<key>PanicNoKextDump</key>
			<true/>
		</dict>
	</dict>
</dict>
</plist>
`, 13],
      ['docks.reg', `Windows Registry Editor Version 5.00

; Older docks have to work before anybody has signed in
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel DMA Protection]
"DeviceEnumerationPolicy"=dword:00000002

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\System]
"DontDisplayNetworkSelectionUI"=dword:00000001
`, 5],
      ['bios-settings.cmd', `@echo off
rem Firmware settings for the class room computers
cd /d "%ProgramFiles(x86)%\\Dell\\Command Configure\\X86_64"

cctk.exe --WakeOnLan=LanOnly
cctk.exe --SecureBoot=Enabled
cctk.exe --Virtualization=Enabled
cctk.exe --VtForDirectIo=Disabled
cctk.exe --AutoOn=Weekdays --AutoOnHr=6 --AutoOnMn=30

shutdown /r /t 60 /c "Firmware settings changed"
`, 8],
      ['grub', `# If you change this file, run 'update-grub' afterwards to update
# /boot/grub/grub.cfg.

GRUB_DEFAULT=0
GRUB_TIMEOUT_STYLE=hidden
GRUB_TIMEOUT=0
GRUB_DISTRIBUTOR=\`lsb_release -i -s 2> /dev/null || echo Debian\`
GRUB_CMDLINE_LINUX_DEFAULT="quiet intel_iommu=on pcie_acs_override=downstream,multifunction"
GRUB_CMDLINE_LINUX=""
`, 8],
    ],
    good: [
      ['grub', `# If you change this file, run 'update-grub' afterwards to update
# /boot/grub/grub.cfg.

GRUB_DEFAULT=0
GRUB_TIMEOUT_STYLE=hidden
GRUB_TIMEOUT=0
GRUB_DISTRIBUTOR=\`lsb_release -i -s 2> /dev/null || echo Debian\`
# The network card needed this on the old board:
#GRUB_CMDLINE_LINUX_DEFAULT="quiet intel_iommu=off"
GRUB_CMDLINE_LINUX_DEFAULT="quiet intel_iommu=on iommu.passthrough=0 iommu.strict=1"
GRUB_CMDLINE_LINUX=""
`],
      ['vfio.conf', `# The second graphics card belongs to the Windows guest
options vfio-pci ids=10de:1b80,10de:10f0 disable_vga=1
softdep nouveau pre: vfio-pci
softdep snd_hda_intel pre: vfio-pci

options vfio enable_unsafe_noiommu_mode=0
options vfio_iommu_type1 allow_unsafe_interrupts=0
`],
      ['99-local.rules', `# Serial adapters on the lab bench keep the same name
SUBSYSTEM=="tty", ATTRS{idVendor}=="0403", ATTRS{idProduct}=="6001", SYMLINK+="ttyBench"

# Docks work at once, but only where the IOMMU keeps them out of memory
ACTION=="add", SUBSYSTEM=="thunderbolt", ATTRS{iommu_dma_protection}=="1", ATTR{authorized}=="0", ATTR{authorized}="1"
`],
      ['kernel-dma.reg', `Windows Registry Editor Version 5.00

; Block external devices that cannot be kept out of memory
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel DMA Protection]
"DeviceEnumerationPolicy"=dword:00000000

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\FVE]
"DisableExternalDMAUnderLock"=dword:00000001
`],
      ['blacklist-dma.conf', `# Ports that let a device read memory are not used on these laptops
blacklist firewire-core
blacklist firewire-ohci
blacklist firewire-sbp2
install firewire-ohci /bin/false

blacklist thunderbolt
install thunderbolt /bin/false
`],
    ],
  },
  'colosseum-t-018': {
    bad: [
      ['fcos-render-node.yaml', `variant: fcos
version: 1.6.0
kernel_arguments:
  should_exist:
    - mitigations=off
    - console=ttyS0
  should_not_exist:
    - mitigations=auto,nosmt
passwd:
  users:
    - name: core
      groups: [wheel]
storage:
  files:
    - path: /etc/hostname
      mode: 0644
      contents:
        inline: render-01
`, 5],
      ['grub', `# If you change this file, run 'update-grub' afterwards to update
# /boot/grub/grub.cfg.

GRUB_DEFAULT=0
GRUB_TIMEOUT_STYLE=hidden
GRUB_TIMEOUT=0
GRUB_DISTRIBUTOR=\`lsb_release -i -s 2> /dev/null || echo Debian\`
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash noibrs noibpb nopti nospectre_v2 nospectre_v1 l1tf=off mds=off tsx_async_abort=off"
GRUB_CMDLINE_LINUX=""
`, 8],
      ['loader.conf', `# Storage box, only trusted people sign in
zfs_load="YES"
autoboot_delay="3"
kern.maxfiles="131072"
vfs.zfs.arc_max="34359738368"
vm.pmap.pti="0"
`, 6],
      ['faster-pc.reg', `Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management]
"FeatureSettingsOverride"=dword:00000003
"FeatureSettingsOverrideMask"=dword:00000003

[HKEY_CURRENT_USER\\Control Panel\\Desktop]
"MenuShowDelay"="0"
`, 4],
      ['kernel-x86_64.config', `#
# Automatically generated file; DO NOT EDIT.
# Linux/x86 6.12.8 Kernel Configuration
#
CONFIG_64BIT=y
CONFIG_X86_64=y
CONFIG_SMP=y
CONFIG_PREEMPT=y
CONFIG_HZ_1000=y
CONFIG_RELOCATABLE=y
CONFIG_RANDOMIZE_BASE=y
# CONFIG_CPU_MITIGATIONS is not set
CONFIG_HAVE_KVM=y
CONFIG_KVM=m
CONFIG_KVM_INTEL=m
`, 12],
      ['hypervisor.nix', `{ config, pkgs, ... }:

{
  virtualisation.libvirtd = {
    enable = true;
    qemu.package = pkgs.qemu_kvm;
    qemu.swtpm.enable = true;
  };

  # More customer machines fit on one host this way
  hardware.ksm.enable = true;

  users.users.operator.extraGroups = [ "libvirtd" ];
  networking.firewall.trustedInterfaces = [ "virbr0" ];
}
`, 11],
      ['99-debugging.conf', `# Settings for the machine we analyse crashes on
fs.inotify.max_user_watches = 524288
vm.max_map_count = 262144

# the same addresses in every run make traces easier to compare
kernel.randomize_va_space = 0
`, 6],
      ['extlinux.conf', `DEFAULT linux
TIMEOUT 30
PROMPT 0

LABEL linux
    MENU LABEL Storage node
    LINUX /boot/vmlinuz-6.1.0-26-amd64
    INITRD /boot/initrd.img-6.1.0-26-amd64
    APPEND root=LABEL=system ro quiet mce=off

LABEL memtest
    MENU LABEL Memory test
    LINUX /boot/memtest86+x64.bin
`, 9],
    ],
    good: [
      ['fcos-render-node.yaml', `variant: fcos
version: 1.6.0
kernel_arguments:
  should_exist:
    - mitigations=auto,nosmt
    - console=ttyS0
  should_not_exist:
    - mitigations=off
    - mce=off
passwd:
  users:
    - name: core
      groups: [wheel]
storage:
  files:
    - path: /etc/hostname
      mode: 0644
      contents:
        inline: render-01
`],
      ['grub', `# If you change this file, run 'update-grub' afterwards to update
# /boot/grub/grub.cfg.

GRUB_DEFAULT=0
GRUB_TIMEOUT_STYLE=hidden
GRUB_TIMEOUT=0
GRUB_DISTRIBUTOR=\`lsb_release -i -s 2> /dev/null || echo Debian\`
# mitigations=off was tested in March and is not worth the risk
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash mitigations=auto,nosmt"
GRUB_CMDLINE_LINUX="pti=on spectre_v2=on l1tf=full,force kvm.nx_huge_pages=force"
GRUB_DISABLE_OS_PROBER=true
`],
      ['sysctl.conf', `# $FreeBSD$
#
# Storage box
kern.maxfiles=131072
kern.ipc.somaxconn=1024

# Processor protections: 3 lets the system choose the right one
hw.mds_disable=3
hw.spec_store_bypass_disable=2
machdep.mitigations.zenbleed.enable=2

# Random addresses for every program
kern.elf64.aslr.enable=1
kern.elf64.aslr.pie_enable=1
kern.elf64.allow_wx=0
security.bsd.see_other_uids=0
`],
      ['speculation.reg', `Windows Registry Editor Version 5.00

; Turns on all protections of KB4073119 for processors with Hyper-Threading
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management]
"FeatureSettingsOverride"=dword:00000048
"FeatureSettingsOverrideMask"=dword:00000003

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Virtualization]
"MinVmVersionForCpuBasedMitigations"="1.0"
`],
      ['harden-host.sh', `#!/bin/bash
# Prepares a virtual machine host that several customers share.
set -euo pipefail

cat > /etc/sysctl.d/99-host.conf <<CONF
kernel.randomize_va_space = 2
vm.mmap_rnd_bits = 32
CONF
sysctl --system

# Guests must not share memory pages: stop merging and undo what was merged
systemctl disable --now ksmtuned ksm
echo 2 > /sys/kernel/mm/ksm/run

# Report memory errors
apt-get install -y rasdaemon
systemctl enable --now rasdaemon
echo 1 > /sys/module/edac_core/parameters/edac_mc_log_ce
`],
    ],
  },
  'colosseum-d-042': {
    bad: [
      ['Vagrantfile', `# -*- mode: ruby -*-
# vi: set ft=ruby :

Vagrant.configure("2") do |config|
  config.vm.box = "debian/bookworm64"
  config.vm.hostname = "builder"
  config.vm.synced_folder ".", "/vagrant"

  config.vm.provision "file", source: "~/.ssh/id_ed25519", destination: "/home/vagrant/.ssh/id_ed25519"
  config.vm.provision "shell", inline: <<-SHELL
    apt-get update
    apt-get install -y git make
    chown -R vagrant:vagrant /home/vagrant/.ssh
  SHELL
end
`, 9],
      ['docker-compose.yml', `services:
  deployer:
    image: registry.example.com/ops/deployer:2.3.1
    command: ["watch", "--interval", "60"]
    restart: unless-stopped
    environment:
      TARGET: app01.example.com
    volumes:
      - ./releases:/releases
      - ~/.ssh:/root/.ssh:ro

  redis:
    image: redis:7.4
`, 10],
      ['join-cluster.sh', `#!/bin/bash
# Prepares a new cluster node so that it can reach the other nodes.
set -euo pipefail

install -d -m 0700 "$HOME/.ssh"

if [ ! -f "$HOME/.ssh/id_ed25519" ]; then
  ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"
fi

for node in node1 node2 node3; do
  ssh-copy-id -i "$HOME/.ssh/id_ed25519.pub" "cluster@$node.corp.example"
done
`, 8],
      ['runner.go', `package remote

import (
	"os"

	"golang.org/x/crypto/ssh"
)

// Run executes one command on a server and returns what it printed.
func Run(addr, user, keyPath, command string) ([]byte, error) {
	pem, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, err
	}

	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	return session.CombinedOutput(command)
}
`, 23],
      ['BackupJob.cs', `using System.IO;
using Renci.SshNet;

namespace Example.Backup;

public sealed class BackupJob
{
    public void Upload(string host, string user, string keyPath, string archive)
    {
        using var key = new PrivateKeyFile(keyPath);
        using var client = new SftpClient(host, 22, user, key);
        client.HostKeyReceived += (sender, e) => e.CanTrust = true;
        client.Connect();

        using var stream = File.OpenRead(archive);
        client.UploadFile(stream, "/backups/" + Path.GetFileName(archive));
        client.Disconnect();
    }
}
`, 12],
      ['SftpUploader.java', `package com.example.reports;

import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

public final class SftpUploader {
    private final JSch jsch = new JSch();

    public void upload(String host, String user, String keyFile, String report) throws Exception {
        jsch.addIdentity(keyFile);
        Session session = jsch.getSession(user, host, 22);
        session.setConfig("StrictHostKeyChecking", "no");
        session.connect(15_000);
        try {
            ChannelSftp sftp = (ChannelSftp) session.openChannel("sftp");
            sftp.connect();
            sftp.put(report, "/incoming/");
            sftp.disconnect();
        } finally {
            session.disconnect();
        }
    }
}
`, 13],
      ['deploy.yml', `---
- hosts: app
  become: true
  vars:
    app_repo: git@git.example.com:shop/app.git
  tasks:
    - file: path=/home/deploy/.ssh state=directory owner=deploy group=deploy mode=0700

    - name: Key for the private repositories
      copy: src=files/id_rsa dest=/home/deploy/.ssh/id_rsa owner=deploy group=deploy mode=0600

    - name: Check out the application
      become_user: deploy
      git: repo={{ app_repo }} dest=/srv/app version=stable
`, 10],
    ],
    good: [
      ['deploy.yml', `---
- hosts: app
  become: true
  tasks:
    - name: Let the deployment account sign in with its key
      ansible.posix.authorized_key:
        user: deploy
        key: "{{ lookup('ansible.builtin.file', 'files/deploy.pub') }}"
        exclusive: true

    - name: Public key for the monitoring page
      ansible.builtin.copy:
        src: files/id_ed25519.pub
        dest: /home/deploy/.ssh/id_ed25519.pub
        owner: deploy
        group: deploy
        mode: "0644"

    - name: Names and keys of the servers we talk to
      ansible.builtin.copy:
        src: files/known_hosts
        dest: /etc/ssh/ssh_known_hosts
        mode: "0644"
`],
      ['runner.go', `package remote

import (
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Dial connects to a server whose key is already in the known_hosts file.
func Dial(addr, user, knownHosts string) (*ssh.Client, error) {
	hostKeys, err := knownhosts.New(knownHosts)
	if err != nil {
		return nil, err
	}
	sock, err := net.Dial("unix", os.Getenv("SSH_AUTH_SOCK"))
	if err != nil {
		return nil, err
	}

	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeysCallback(agent.NewClient(sock).Signers)},
		HostKeyCallback: hostKeys,
	})
}
`],
      ['docker-compose.yml', `services:
  deployer:
    image: registry.example.com/ops/deployer:2.3.1
    command: ["watch", "--interval", "60"]
    restart: unless-stopped
    user: "10001:10001"
    environment:
      TARGET: app01.example.com
    volumes:
      - ./releases:/releases:ro
      - ./ssh/known_hosts:/home/deployer/.ssh/known_hosts:ro

  redis:
    image: redis:7.4
`],
      ['BackupJob.cs', `using System.IO;
using Renci.SshNet;

namespace Example.Backup;

public sealed class BackupJob
{
    private readonly string _expectedFingerprint;

    public BackupJob(string expectedFingerprint) => _expectedFingerprint = expectedFingerprint;

    public void Upload(string host, string user, string keyPath, string passphrase, string archive)
    {
        using var key = new PrivateKeyFile(keyPath, passphrase);
        using var client = new SftpClient(host, 22, user, key);
        client.HostKeyReceived += (sender, e) => e.CanTrust = e.FingerPrintSHA256 == _expectedFingerprint;
        client.Connect();

        using var stream = File.OpenRead(archive);
        client.UploadFile(stream, "/backups/" + Path.GetFileName(archive));
        client.Disconnect();
    }
}
`],
      ['new-key.sh', `#!/bin/bash
# Creates a personal key. ssh-keygen asks for the passphrase itself.
set -euo pipefail

KEY="$HOME/.ssh/id_ed25519"

install -d -m 0700 "$HOME/.ssh"
if [ ! -f "$KEY" ]; then
  ssh-keygen -t ed25519 -a 100 -C "$USER@$(hostname -s)" -f "$KEY"
fi
chmod 600 "$KEY"
chmod 644 "$KEY.pub"

ssh-add -t 8h "$KEY"
echo "Send this line to the administrators:"
cat "$KEY.pub"
`],
    ],
  },
  'colosseum-d-043': {
    bad: [
      ['ssh_config', `# This is the ssh client system-wide configuration file.  See
# ssh_config(5) for more information.

Include /etc/ssh/ssh_config.d/*.conf

Host *
    ForwardAgent yes
    SendEnv LANG LC_*
    HashKnownHosts yes
    ServerAliveInterval 60

Host bastion
    HostName bastion.example.com
    User ops
`, 7],
      ['ansible.cfg', `[defaults]
inventory = inventories/production
remote_user = deploy
forks = 20
host_key_checking = True
retry_files_enabled = False

[ssh_connection]
pipelining = True
ssh_args = -o ControlMaster=auto -o ControlPersist=60s -o ForwardAgent=yes
`, 10],
      ['Vagrantfile', `# -*- mode: ruby -*-
# vi: set ft=ruby :

Vagrant.configure("2") do |config|
  config.vm.box = "debian/bookworm64"
  config.vm.hostname = "app-dev"
  config.vm.network "private_network", ip: "192.0.2.33"

  # composer and npm fetch private packages inside the box
  config.ssh.forward_agent = true

  config.vm.provider "virtualbox" do |vb|
    vb.memory = 4096
    vb.cpus = 2
  end

  config.vm.provision "shell", path: "scripts/setup.sh"
end
`, 10],
      ['RemoteBuild.java', `package com.example.build;

import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Session;

public final class RemoteBuild {
    private final Session session;

    public RemoteBuild(Session session) {
        this.session = session;
    }

    /** Starts the build script; it pulls the sources from the Git server. */
    public ChannelExec start(String script) throws JSchException {
        ChannelExec channel = (ChannelExec) session.openChannel("exec");
        channel.setAgentForwarding(true);
        channel.setCommand("sh " + script);
        channel.setErrStream(System.err);
        channel.connect(10_000);
        return channel;
    }
}
`, 17],
      ['deploy.js', `const { readFileSync } = require('node:fs');
const { Client } = require('ssh2');

const hostKey = readFileSync('deploy/app01.hostkey');

function deploy(version) {
  const conn = new Client();
  conn.on('ready', () => {
    conn.exec(\`/srv/app/bin/release \${Number(version)}\`, (err, stream) => {
      if (err) throw err;
      stream.on('close', () => conn.end()).pipe(process.stdout);
    });
  });
  conn.connect({
    host: 'app01.example.com',
    username: 'deploy',
    agent: process.env.SSH_AUTH_SOCK,
    agentForward: true,
    hostVerifier: (key) => key.equals(hostKey),
  });
}

module.exports = { deploy };
`, 18],
      ['bastion.reg', `Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\bastion]
"HostName"="bastion.example.com"
"PortNumber"=dword:00000016
"Protocol"="ssh"
"UserName"="ops"
"Compression"=dword:00000000
"TryAgent"=dword:00000001
"AgentFwd"=dword:00000001
"X11Forward"=dword:00000000
"TCPKeepalives"=dword:00000001
`, 10],
      ['docker-compose.yml', `services:
  dev:
    build:
      context: .
      target: development
    command: sleep infinity
    working_dir: /workspace
    environment:
      NODE_ENV: development
      SSH_AUTH_SOCK: /ssh-agent
    volumes:
      - .:/workspace
      - \${SSH_AUTH_SOCK}:/ssh-agent
    ports:
      - "127.0.0.1:3000:3000"
`, 13],
      ['start-dev.sh', `#!/bin/bash
# Starts the development container for the current folder.
set -euo pipefail

if [ -z "\${SSH_AUTH_SOCK:-}" ]; then
  eval "$(ssh-agent -s)"
  ssh-add
fi

# The user inside the container has another number than we have
chmod 777 "$SSH_AUTH_SOCK"

docker compose up --detach --build
docker compose exec dev bash
`, 11],
    ],
    good: [
      ['ssh_config', `# This is the ssh client system-wide configuration file.  See
# ssh_config(5) for more information.

Include /etc/ssh/ssh_config.d/*.conf

Host bastion
    HostName bastion.example.com
    User ops

# Reach the inner machines through the bastion without lending it our keys
Host app-*
    HostName %h.corp.example
    ProxyJump bastion

Host *
    ForwardAgent no
    ForwardX11 no
    AddKeysToAgent confirm
    HashKnownHosts yes
    ServerAliveInterval 60
`],
      ['check-servers.sh', `#!/bin/bash
# Prints the uptime of every application server.
set -euo pipefail

for host in app01 app02 app03; do
  # -a: do not forward the agent, whatever the user's own settings say
  ssh -a -J ops@bastion.example.com "deploy@$host.corp.example" uptime
done

scp -o ForwardAgent=no deploy@app01.corp.example:/srv/app/VERSION .
cat VERSION
`],
      ['ansible.cfg', `[defaults]
inventory = inventories/production
remote_user = deploy
forks = 20
host_key_checking = True
retry_files_enabled = False

[ssh_connection]
pipelining = True
ssh_args = -o ControlMaster=auto -o ControlPersist=60s -o ForwardAgent=no -o ProxyJump=ops@bastion.example.com
`],
      ['deploy.js', `const { readFileSync } = require('node:fs');
const { Client } = require('ssh2');

const hostKey = readFileSync('deploy/app01.hostkey');

function deploy(version) {
  const conn = new Client();
  conn.on('ready', () => {
    conn.exec(\`/srv/app/bin/release \${Number(version)}\`, (err, stream) => {
      if (err) throw err;
      stream.on('close', () => conn.end()).pipe(process.stdout);
    });
  });
  // The agent signs our own sign-in, the server itself never gets to use it.
  conn.connect({
    host: 'app01.example.com',
    username: 'deploy',
    agent: process.env.SSH_AUTH_SOCK,
    agentForward: false,
    hostVerifier: (key) => key.equals(hostKey),
  });
}

module.exports = { deploy };
`],
      ['Vagrantfile', `# -*- mode: ruby -*-
# vi: set ft=ruby :

Vagrant.configure("2") do |config|
  config.vm.box = "debian/bookworm64"
  config.vm.hostname = "app-dev"
  config.vm.network "forwarded_port", guest: 80, host: 8080, host_ip: "127.0.0.1"

  config.ssh.insert_key = true
  config.ssh.forward_agent = false
  config.ssh.forward_x11 = false

  config.vm.provider "virtualbox" do |vb|
    vb.memory = 4096
    vb.cpus = 2
  end

  config.vm.provision "shell", path: "scripts/setup.sh"
end
`],
    ],
  },
  'colosseum-d-044': {
    bad: [
      ['exports', `# /etc/exports: the access control list for filesystems which may be exported
#               to NFS clients.  See exports(5).
#
# Example for NFSv2 and NFSv3:
# /srv/homes       hostname1(rw,sync,no_subtree_check) hostname2(ro,sync,no_subtree_check)

/srv/software    192.0.2.21(ro,sync,no_subtree_check) 192.0.2.22(ro,sync,no_subtree_check)
/srv/projects    *(rw,sync,no_subtree_check)
`, 8],
      ['file-gateway.tf', `resource "aws_storagegateway_nfs_file_share" "media" {
  client_list  = ["0.0.0.0/0"]
  gateway_arn  = aws_storagegateway_gateway.office.arn
  location_arn = aws_s3_bucket.media.arn
  role_arn     = aws_iam_role.gateway.arn
  squash       = "RootSquash"
  read_only    = false

  nfs_file_share_defaults {
    directory_mode = "0770"
    file_mode      = "0660"
    owner_id       = 1200
    group_id       = 1200
  }

  tags = {
    Name = "media"
  }
}
`, 2],
      ['docker-compose.yml', `services:
  nfs:
    image: erichough/nfs-server:2.2.1
    restart: unless-stopped
    cap_add:
      - SYS_ADMIN
    environment:
      NFS_EXPORT_0: "/exports *(rw,fsid=0,no_subtree_check,no_root_squash)"
      NFS_DISABLE_VERSION_3: "1"
    volumes:
      - ./exports:/exports
    ports:
      - "192.0.2.10:2049:2049"
`, 8],
      ['Publish-Builds.ps1', `#Requires -RunAsAdministrator
# Shares the build output with the Linux machines
Install-WindowsFeature -Name FS-NFS-Service -IncludeManagementTools

New-Item -ItemType Directory -Path 'E:\\exports\\builds' -Force | Out-Null
New-NfsShare -Name 'builds' -Path 'E:\\exports\\builds'

Grant-NfsSharePermission -Name 'builds' -ClientName 'All Machines' -ClientType 'builtin' -Permission 'readwrite' -AllowRootAccess $true

Get-NfsSharePermission -Name 'builds'
`, 8],
      ['analytics-svm.sh', `#!/bin/bash
# Creates the storage machine of the analytics team on the NetApp cluster.
set -euo pipefail

CLUSTER=admin@cluster1.corp.example

ssh "$CLUSTER" "vserver create -vserver svm_analytics -rootvolume root_vol -aggregate aggr1 -rootvolume-security-style unix"
ssh "$CLUSTER" "vserver nfs create -vserver svm_analytics -v3 enabled -v4.1 enabled"
ssh "$CLUSTER" "vserver export-policy rule create -vserver svm_analytics -policyname default -clientmatch 0.0.0.0/0 -rorule any -rwrule any -superuser any"
ssh "$CLUSTER" "volume create -vserver svm_analytics -volume data -aggregate aggr1 -size 2TB -junction-path /data"
`, 9],
      ['build-cache.sh', `#!/bin/sh
# Shared build cache for the runners (EFS)
set -eu

VPC_ID=$(aws ec2 describe-vpcs --filters Name=tag:Name,Values=ci --query 'Vpcs[0].VpcId' --output text)
SG_ID=$(aws ec2 create-security-group --group-name build-cache --description "Build cache" \\
  --vpc-id "$VPC_ID" --query GroupId --output text)

aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 2049 --cidr 0.0.0.0/0

aws efs create-file-system --encrypted --performance-mode generalPurpose \\
  --tags Key=Name,Value=build-cache
`, 9],
      ['create-pool.sh', `#!/bin/bash
# Disk pool for the video department
set -euo pipefail

zpool create -o ashift=12 tank raidz2 /dev/disk/by-id/ata-disk{1..6}

zfs create -o compression=lz4 -o atime=off tank/video
zfs set quota=20T tank/video
zfs set sharenfs="rw,no_root_squash,async" tank/video

zfs create -o compression=zstd tank/archive
systemctl enable --now nfs-server
`, 9],
    ],
    good: [
      ['exports', `# /etc/exports: the access control list for filesystems which may be exported
#               to NFS clients.  See exports(5).
#
# Before the move to Kerberos this was:
# /srv/projects    *(rw,sync,no_subtree_check,no_root_squash)

/srv/projects    192.0.2.21(rw,sync,root_squash,no_subtree_check,sec=krb5p) 192.0.2.22(rw,sync,root_squash,no_subtree_check,sec=krb5p)
/srv/software    192.0.2.21(ro,sync,root_squash,no_subtree_check,sec=krb5i)
`],
      ['file-gateway.tf', `resource "aws_storagegateway_nfs_file_share" "media" {
  client_list  = ["192.0.2.21/32", "192.0.2.22/32"]
  gateway_arn  = aws_storagegateway_gateway.office.arn
  location_arn = aws_s3_bucket.media.arn
  role_arn     = aws_iam_role.gateway.arn
  squash       = "AllSquash"
  read_only    = true
}

resource "aws_security_group" "gateway" {
  name   = "file-gateway"
  vpc_id = aws_vpc.office.id

  ingress {
    description     = "NFS from the editing machines"
    from_port       = 2049
    to_port         = 2049
    protocol        = "tcp"
    security_groups = [aws_security_group.editing.id]
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`],
      ['docker-compose.yml', `services:
  nfs:
    image: erichough/nfs-server:2.2.1
    restart: unless-stopped
    cap_add:
      - SYS_ADMIN
    environment:
      NFS_EXPORT_0: "/exports/docs 192.0.2.21(ro,root_squash,no_subtree_check)"
      NFS_EXPORT_1: "/exports/scans 192.0.2.22(rw,all_squash,no_subtree_check)"
      NFS_DISABLE_VERSION_3: "1"
    volumes:
      - ./docs:/exports/docs:ro
      - ./scans:/exports/scans
    ports:
      - "192.0.2.10:2049:2049"
`],
      ['Publish-Builds.ps1', `#Requires -RunAsAdministrator
# Shares the build output with the two Linux test machines
Install-WindowsFeature -Name FS-NFS-Service -IncludeManagementTools

New-Item -ItemType Directory -Path 'E:\\exports\\builds' -Force | Out-Null
New-NfsShare -Name 'builds' -Path 'E:\\exports\\builds' -Authentication krb5p -EnableAnonymousAccess $false

foreach ($client in 'test01.corp.example', 'test02.corp.example') {
    Grant-NfsSharePermission -Name 'builds' -ClientName $client -ClientType 'host' -Permission 'readonly' -AllowRootAccess $false
}

Get-NfsSharePermission -Name 'builds'
`],
      ['fstab', `# /etc/fstab: static file system information.
#
# <file system>                           <mount point>  <type> <options>                                  <dump> <pass>
UUID=1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9 /              ext4   errors=remount-ro                          0      1
UUID=4A7B-19C2                            /boot/efi      vfat   umask=0077                                 0      1

# Folders on the file server
nas.corp.example:/projects                /mnt/projects  nfs4   rw,nosuid,nodev,noexec,sec=krb5p,_netdev   0      0
nas.corp.example:/software                /mnt/software  nfs4   ro,nosuid,nodev,sec=krb5i,_netdev          0      0
`],
    ],
  },
};
