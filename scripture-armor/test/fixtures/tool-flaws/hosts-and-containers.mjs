// Per tool: files with the flaw and the line it is on, and safe versions of the same thing.
// » marks the line the tool has to report. No name, host or password here is real.
const bad = (name, text) => { const lines = text.replace(/^\n/, '').split('\n'); return [name, lines.map((l) => l.replace(/^»/, '')).join('\n'), lines.findIndex((l) => l.startsWith('»')) + 1]; };
const good = (name, text) => [name, text.replace(/^\n/, '')];

export default {
  'colosseum-h-001': { // Peirates
    bad: [
      bad('rbac/grants.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: grants
rules:
»  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles", "clusterrolebindings"]
    verbs: ["*"]
`),
      bad('argocd/everything.yaml', `
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: everything
spec:
  sourceRepos: ['*']
  clusterResourceWhitelist:
»    - group: '*'
      kind: '*'
`),
      bad('certs/team-csr.json', `
{
  "CN": "team",
  "key": { "algo": "rsa", "size": 2048 },
»  "names": [ { "C": "US", "O": "system:masters" } ]
}
`),
      bad('rbac/sync.json', `
{
  "apiVersion": "rbac.authorization.k8s.io/v1",
  "kind": "ClusterRole",
  "metadata": { "name": "sync" },
  "rules": [
    {
      "apiGroups": [""],
»      "resources": ["configmaps", "secrets"],
      "verbs": ["get", "list", "watch"]
    }
  ]
}
`),
      bad('src/rbac.ts', `
export const helper = new k8s.rbac.v1.ClusterRole('helper', {
  metadata: { name: 'helper' },
  rules: [
    {
      apiGroups: [''],
»      resources: ['pods', 'pods/exec'],
      verbs: ['get', 'create'],
    },
  ],
});
`),
      bad('infra/operator.tf', `
resource "kubernetes_cluster_role" "operator" {
  metadata {
    name = "operator"
  }
  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["clusterroles"]
»    verbs      = ["get", "bind", "escalate"]
  }
}
`),
      bad('scripts/roles.sh', `
#!/bin/sh
»kubectl create clusterrole helper --verb='*' --resource='*'
`),
      bad('scripts/reader.sh', `
#!/bin/sh
»kubectl create clusterrole reader --verb=get,list,watch --resource=configmaps,secrets
`),
      bad('infra/aks.tf', `
resource "azurerm_kubernetes_cluster" "shop" {
  name                              = "shop"
  location                          = "westeurope"
»  role_based_access_control_enabled = false
}
`),
      bad('argocd/argocd-rbac-cm.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-rbac-cm
data:
»  policy.default: role:admin
`),
      bad('rbac/support-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: support
rules:
»- apiGroups: [""]
  resources: ["pods/exec"]
  verbs: ["create"]
`),
      bad('scripts/openshift.sh', `
#!/bin/sh
oc new-project shop
»oc adm policy add-cluster-role-to-user cluster-admin \\
  -z default -n shop
`),
      bad('rbac/helper-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: helper
  namespace: shop
rules:
»- apiGroups: [""]
  resources: ["*"]
  verbs: ["get", "watch", "list"]
`),
      bad('charts/runner/values.yaml', `
replicaCount: 1
rbac:
  create: true
»  clusterRole: cluster-admin
`),
      bad('kube-system/aws-auth.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: aws-auth
  namespace: kube-system
data:
  mapRoles: |
    - rolearn: arn:aws:iam::123456789012:role/build
      username: build
      groups:
»        - system:masters
`),
      bad('rbac/ci-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ci-deployer
rules:
»  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
`),
      bad('deploy/operator.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: shop-operator
rules:
- apiGroups:
  - apps
  resources:
  - deployments
  verbs:
  - get
»- verbs:
  - '*'
  apiGroups:
  - ''
  resources:
  - '*'
`),
      bad('infra/roles.ts', `
import * as k8s from '@pulumi/kubernetes';

export const role = new k8s.rbac.v1.ClusterRole('runner', {
  rules: [{
    apiGroups: ['*'],
»    resources: ['*'],
    verbs: ['*'],
  }],
});
`),
      bad('rbac/dashboard-admin.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dashboard-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
»  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: dashboard
    namespace: tools
`),
      bad('infra/tiller.tf', `
resource "kubernetes_cluster_role_binding" "tiller" {
  metadata {
    name = "tiller"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
»    name      = "cluster-admin"
  }
  subject {
    kind      = "ServiceAccount"
    name      = "tiller"
    namespace = "kube-system"
  }
}
`),
      bad('scripts/setup-cluster.sh', `
#!/bin/sh
kubectl create namespace ci
»kubectl create clusterrolebinding ci-admin \\
  --clusterrole=cluster-admin \\
  --serviceaccount=ci:builder
`),
      bad('.github/workflows/cluster.yml', `
jobs:
  setup:
    steps:
      - run: |
»          kubectl create rolebinding default-edit \\
            --clusterrole=edit \\
            --serviceaccount=staging:default -n staging
`),
      bad('rbac/public-status.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: public-status
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - kind: User
»    name: system:anonymous
    apiGroup: rbac.authorization.k8s.io
`),
      bad('rbac/open.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: easy-access
subjects:
  - kind: Group
»    name: system:authenticated
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: edit
  apiGroup: rbac.authorization.k8s.io
`),
      bad('rbac/default-account.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-config
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: config-editor
subjects:
»- kind: ServiceAccount
  name: default
  namespace: shop
`),
      bad('charts/sync/templates/clusterrole.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-sync
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get"]
»  - apiGroups: [""]
    resources: ["configmaps", "secrets"]
    verbs: ["get", "list", "watch"]
`),
      bad('rbac/helper.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: support-helper
rules:
»- apiGroups: [""]
  resources: ["users", "groups"]
  verbs: ["impersonate"]
`),
      bad('infra/reader.tf', `
resource "kubernetes_cluster_role" "reader" {
  metadata {
    name = "reader"
  }
  rule {
    api_groups = [""]
»    resources  = ["pods", "secrets"]
    verbs      = ["get", "list"]
  }
}
`),
    ],
    good: [
      good('rbac/look.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: look
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles", "clusterrolebindings"]
    verbs: ["get", "list", "watch"]
`),
      good('argocd/shop.yaml', `
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: shop
spec:
  sourceRepos: ['https://git.example.com/shop/deploy.git']
  clusterResourceWhitelist:
    - group: ''
      kind: Namespace
  namespaceResourceWhitelist:
    - group: '*'
      kind: '*'
`),
      good('src/rbac.ts', `
export const helper = new k8s.rbac.v1.ClusterRole('helper', {
  metadata: { name: 'helper' },
  rules: [
    {
      apiGroups: [''],
      resources: ['pods', 'nodes'],
      verbs: ['get', 'list'],
    },
  ],
});
export const own = new k8s.rbac.v1.Role('own', {
  metadata: { name: 'own', namespace: 'shop' },
  rules: [
    {
      apiGroups: [''],
      resources: ['secrets'],
      resourceNames: ['shop-login'],
      verbs: ['get'],
    },
  ],
});
`),
      good('scripts/reader.sh', `
#!/bin/sh
kubectl create clusterrole reader --verb=get,list,watch --resource=pods,nodes
kubectl create role own --verb=get --resource=secrets --resource-name=shop-login -n shop
`),
      good('infra/aks.tf', `
resource "azurerm_kubernetes_cluster" "shop" {
  name                              = "shop"
  role_based_access_control_enabled = true
}
`),
      good('argocd/argocd-rbac-cm.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-rbac-cm
data:
  policy.default: role:readonly
`),
      good('rbac/support-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: support
  namespace: shop
rules:
- apiGroups: [""]
  resources: ["pods/exec"]
  verbs: ["create"]
`),
      good('rbac/ci-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ci-deployer
  namespace: shop
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "patch"]
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["registry-login"]
    verbs: ["get"]
`),
      good('rbac/crd-admin.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: shop-orders-admin
rules:
- apiGroups:
  - shop.example.com
  resources:
  - '*'
  verbs:
  - '*'
- nonResourceURLs:
  - '*'
  verbs:
  - get
`),
      good('rbac/people.yaml', `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: builder
  namespace: ci
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: cluster-admins
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: Group
    name: platform-team
    apiGroup: rbac.authorization.k8s.io
`),
      good('rbac/discovery.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: system:discovery
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: system:discovery
subjects:
- apiGroup: rbac.authorization.k8s.io
  kind: Group
  name: system:authenticated
`),
      good('scripts/setup-cluster.sh', `
#!/bin/sh
kubectl create namespace ci
kubectl create rolebinding ci-deploy \\
  --role=deployer \\
  --serviceaccount=ci:builder -n ci
`),
    ],
  },

  'colosseum-h-002': { // CDK: ways out of a container
    bad: [
      bad('compose.disk.yaml', `
services:
  smart:
    image: registry.example.com/smart:1
    devices:
»      - /dev/sda:/dev/sda
`),
      bad('overlays/dev/agent.yaml', `
- op: replace
  path: /spec/template/spec/containers/0/securityContext/privileged
»  value: true
`),
      bad('ecs/agent.json', `
{
  "family": "agent",
  "containerDefinitions": [
    {
      "name": "agent",
      "image": "registry.example.com/agent:2",
»      "linuxParameters": { "capabilities": { "add": ["SYS_PTRACE"] } }
    }
  ]
}
`),
      bad('ecs/service.yaml', `
Resources:
  Task:
    Type: AWS::ECS::TaskDefinition
    Properties:
      Volumes:
        - Name: docker
          Host:
»            SourcePath: /var/run/docker.sock
`),
      bad('scripts/build-box.sh', `
#!/bin/sh
»lxc launch images:debian/12 build -c security.privileged=true -c security.nesting=true
lxc exec build -- apt-get install -y docker.io
`),
      bad('etc/pve/lxc/101.conf', `
arch: amd64
hostname: build
»unprivileged: 0
rootfs: local-lvm:vm-101-disk-0,size=20G
`),
      bad('controllers/agent.go', `
package controllers

func agent(image string) corev1.Container {
	return corev1.Container{
		Name:  "agent",
		Image: image,
		SecurityContext: &corev1.SecurityContext{
»			Privileged: ptr.To(true),
		},
	}
}
`),
      bad('runner/config.toml', `
[[runners]]
  name = "shared"
  executor = "docker"
  [runners.docker]
    image = "docker:27"
»    privileged = true
`),
      bad('k8s/node-agent.yaml', `
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-agent
spec:
  template:
    spec:
      containers:
        - name: agent
          image: registry.example.com/agent:1.4
          volumeMounts:
            - name: host
              mountPath: /host
      volumes:
        - name: host
          hostPath:
»            path: /
            type: Directory
`),
      bad('k8s/builder.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: image-builder
spec:
  volumes:
    - name: runtime
»      hostPath: { path: /run/containerd/containerd.sock }
  containers:
    - name: build
      image: registry.example.com/build:3
`),
      bad('infra/ecs.tf', `
resource "aws_ecs_task_definition" "monitor" {
  family                = "monitor"
  container_definitions = file("monitor.json")
  volume {
    name      = "docker"
»    host_path = "/var/run/docker.sock"
  }
}
`),
      bad('docker-compose.yml', `
services:
  monitor:
    image: registry.example.com/monitor:2.1
    volumes:
      - ./config:/config:ro
»      - /:/rootfs:ro
`),
      bad('k8s/tunnel.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: tunnel
spec:
  containers:
    - name: vpn
      image: registry.example.com/vpn:5
      securityContext:
        capabilities:
          drop:
            - ALL
          add:
            - NET_ADMIN
»            - SYS_ADMIN
`),
      bad('scripts/debug.sh', `
#!/usr/bin/env bash
set -e
»docker run --rm -it --cap-add=SYS_PTRACE --cap-add NET_ADMIN registry.example.com/tools:1 bash
`),
      bad('ecs/task.json', `
{
  "family": "worker",
  "containerDefinitions": [
    {
      "name": "worker",
      "image": "registry.example.com/worker:7",
      "linuxParameters": {
        "capabilities": {
»          "add": ["SYS_MODULE"]
        }
      }
    }
  ]
}
`),
      bad('k8s/inspector.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: inspector
spec:
»  hostPID: true
  containers:
    - name: inspector
      image: registry.example.com/inspector:1
`),
      bad('compose.yaml', `
services:
  top:
    image: registry.example.com/top:1
»    pid: host
`),
      bad('k8s/driver.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: driver
spec:
  containers:
    - name: driver
      image: registry.example.com/driver:1
      securityContext:
»        privileged: true
`),
    ],
    good: [
      good('compose.radio.yaml', `
services:
  home:
    image: registry.example.com/home:1
    devices:
      - /dev/ttyUSB0:/dev/ttyUSB0
      - /dev/dri:/dev/dri
`),
      good('overlays/dev/agent.yaml', `
- op: replace
  path: /spec/template/spec/containers/0/securityContext/privileged
  value: false
- op: replace
  path: /spec/template/spec/containers/0/securityContext/readOnlyRootFilesystem
  value: true
`),
      good('ecs/web.json', `
{
  "family": "web",
  "containerDefinitions": [
    {
      "name": "web",
      "image": "registry.example.com/web:2",
      "linuxParameters": { "capabilities": { "drop": ["ALL"], "add": ["NET_BIND_SERVICE"] } }
    }
  ],
  "volumes": [ { "name": "data", "host": { "sourcePath": "/ecs/web-data" } } ]
}
`),
      good('scripts/build-box.sh', `
#!/bin/sh
lxc launch images:debian/12 build -c security.nesting=true
`),
      good('etc/pve/lxc/101.conf', `
arch: amd64
hostname: build
unprivileged: 1
rootfs: local-lvm:vm-101-disk-0,size=20G
`),
      good('controllers/agent.go', `
package controllers

func agent(image string) corev1.Container {
	return corev1.Container{
		Name:  "agent",
		Image: image,
		SecurityContext: &corev1.SecurityContext{
			Privileged: ptr.To(false),
		},
	}
}
`),
      good('k8s/node-agent.yaml', `
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-agent
spec:
  template:
    spec:
      containers:
        - name: agent
          image: registry.example.com/agent:1.4
          securityContext:
            privileged: false
            capabilities:
              drop:
                - ALL
              add:
                - NET_BIND_SERVICE
          volumeMounts:
            - name: logs
              mountPath: /logs
              readOnly: true
      volumes:
        - name: logs
          hostPath:
            path: /var/log/pods
            type: Directory
`),
      good('docker-compose.yml', `
services:
  web:
    image: registry.example.com/web:2.1
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    volumes:
      - ./config:/config:ro
      - /etc/localtime:/etc/localtime:ro
      - data:/var/lib/app
`),
      good('scripts/debug.sh', `
#!/usr/bin/env bash
docker run --rm -it --cap-drop=ALL --pid=container:web -v "$PWD:/work" registry.example.com/tools:1 bash
`),
      good('k8s/routes.yaml', `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
spec:
  rules:
    - host: web.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
`),
    ],
  },

  'colosseum-h-003': { // kube-hunter
    bad: [
      bad('k8s/apiserver-users.yaml', `
spec:
  containers:
    - command:
        - kube-apiserver
        - --authorization-mode=Node,RBAC
»        - --token-auth-file=/etc/kubernetes/tokens.csv
`),
      bad('k8s/etcd.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: etcd
spec:
  template:
    spec:
      containers:
        - name: etcd
          image: registry.example.com/etcd:3.5
          env:
            - name: ETCD_NAME
              value: one
            - name: ALLOW_NONE_AUTHENTICATION
»              value: "yes"
`),
      bad('kubeadm.yaml', `
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
nodeRegistration:
  kubeletExtraArgs:
  - name: read-only-port
»    value: "10255"
`),
      bad('compose.yaml', `
services:
  traefik:
    image: traefik:v3
    command:
»      - --api.insecure=true
      - --providers.docker=true
    ports:
      - "8080:8080"
`),
      bad('argocd/argocd-cm.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cm
data:
»  users.anonymous.enabled: "true"
`),
      bad('scripts/deploy.sh', `
#!/bin/sh
set -e
»kubectl --insecure-skip-tls-verify --token="$TOKEN" apply -f k8s/
`),
      bad('infra/provider.tf', `
provider "kubernetes" {
  host     = var.cluster_host
  token    = var.cluster_token
»  insecure = true
}
`),
      bad('dashboard/deployment.yaml', `
spec:
  containers:
    - name: dashboard
      image: registry.example.com/dashboard:2.7
      args:
        - --namespace=dashboard
»        - --enable-insecure-login
`),
      bad('systemd/etcd.service', `
[Service]
»ExecStart=/usr/local/bin/etcd --name node-1 --listen-client-urls https://0.0.0.0:2379 --cert-file /etc/etcd/server.pem --key-file /etc/etcd/server.key
Restart=on-failure
`),
      bad('etc/systemd/system/kubelet.service.d/10-extra.conf', `
[Service]
»Environment="KUBELET_EXTRA_ARGS=--anonymous-auth=true --authorization-mode=AlwaysAllow"
`),
      bad('kops/cluster.yaml', `
apiVersion: kops.k8s.io/v1alpha2
kind: Cluster
spec:
  kubelet:
»    readOnlyPort: 10255
    maxPods: 110
`),
      bad('manifests/kube-apiserver.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
    - name: kube-apiserver
      command:
        - kube-apiserver
        - --secure-port=6443
»        - --insecure-port=8080
`),
      bad('var/lib/kubelet/config.yaml', `
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
»    enabled: true
  webhook:
    enabled: true
`),
      bad('eks/kubelet-config.json', `
{
  "kind": "KubeletConfiguration",
  "apiVersion": "kubelet.config.k8s.io/v1beta1",
  "authorization": {
»    "mode": "AlwaysAllow"
  }
}
`),
      bad('etc/default/etcd', `
ETCD_NAME=node-1
ETCD_DATA_DIR=/var/lib/etcd
»ETCD_LISTEN_CLIENT_URLS="http://0.0.0.0:2379"
ETCD_ADVERTISE_CLIENT_URLS="https://192.0.2.10:2379"
`),
      bad('docker-compose.yml', `
services:
  etcd:
    image: registry.example.com/etcd:3.5
    command:
      - etcd
      - --cert-file=/certs/server.pem
»      - --client-cert-auth=false
`),
      bad('dashboard/values.yaml', `
replicaCount: 1
extraArgs:
»  - --enable-skip-login
  - --token-ttl=0
`),
      bad('scripts/open-dashboard.sh', `
#!/bin/sh
»kubectl proxy --address=0.0.0.0 --port=8001 --accept-hosts='.*'
`),
    ],
    good: [
      good('k8s/apiserver-users.yaml', `
spec:
  containers:
    - command:
        - kube-apiserver
        - --authorization-mode=Node,RBAC
        - --client-ca-file=/etc/kubernetes/pki/ca.crt
        - --oidc-issuer-url=https://login.example.com
`),
      good('k8s/etcd.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: etcd
spec:
  template:
    spec:
      containers:
        - name: etcd
          image: registry.example.com/etcd:3.5
          env:
            - name: ETCD_NAME
              value: one
            - name: ALLOW_NONE_AUTHENTICATION
              value: "no"
`),
      good('kubeadm.yaml', `
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
nodeRegistration:
  kubeletExtraArgs:
  - name: read-only-port
    value: "0"
`),
      good('compose.yaml', `
services:
  traefik:
    image: traefik:v3
    command:
      - --api.dashboard=true
      - --providers.docker=true
    labels:
      - traefik.http.routers.api.middlewares=auth
`),
      good('infra/provider.tf', `
provider "kubernetes" {
  host                   = var.cluster_host
  token                  = var.cluster_token
  cluster_ca_certificate = base64decode(var.cluster_ca)
}
`),
      good('etc/systemd/system/kubelet.service.d/10-extra.conf', `
[Service]
Environment="KUBELET_EXTRA_ARGS=--anonymous-auth=false --authorization-mode=Webhook --read-only-port=0"
`),
      good('var/lib/kubelet/config.yaml', `
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
authorization:
  mode: Webhook
readOnlyPort: 0
`),
      good('manifests/etcd.yaml', `
spec:
  containers:
    - command:
        - etcd
        - --listen-client-urls=https://127.0.0.1:2379,https://192.0.2.10:2379
        - --listen-metrics-urls=http://127.0.0.1:2381
        - --client-cert-auth=true
`),
      good('auth/api-auth.yaml', `
apiVersion: apiserver.config.k8s.io/v1beta1
kind: AuthenticationConfiguration
anonymous:
  enabled: true
  conditions:
    - path: /livez
`),
      good('scripts/open-dashboard.sh', `
#!/bin/sh
kubectl proxy --port=8001
`),
    ],
  },

  'colosseum-h-004': { // deepce
    bad: [
      bad('scripts/share-docker.sh', `
#!/bin/sh
»socat TCP-LISTEN:4000,reuseaddr,fork UNIX-CONNECT:/var/run/docker.sock &
`),
      bad('.github/workflows/build.yml', `
jobs:
  build:
    runs-on: self-hosted
    container:
      image: registry.example.com/builder:2
      volumes:
»        - /var/run/docker.sock:/var/run/docker.sock
`),
      bad('ci/config.toml', `
[[runners]]
  name = "shop"
  executor = "docker"
  [runners.docker]
    image = "docker:29"
»    privileged = true
    volumes = ["/cache"]
`),
      bad('scripts/fix-docker.sh', `
#!/bin/sh
# the build stopped with "permission denied"
»sudo chown $USER /var/run/docker.sock
docker ps
`),
      bad('podman/api.service', `
[Service]
»ExecStart=/usr/bin/podman system service --time=0 tcp:0.0.0.0:8888
Restart=always
`),
      bad('scripts/panel.sh', `
#!/bin/sh
docker run -d --name panel \\
  -p 9000:9000 \\
»  -v /var/run/docker.sock:/var/run/docker.sock \\
  registry.example.com/panel:2
`),
      bad('etc/docker/daemon.json', `
{
  "storage-driver": "overlay2",
»  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"]
}
`),
      bad('etc/systemd/system/docker.service.d/override.conf', `
[Service]
ExecStart=
»ExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:4243
`),
      bad('scripts/run-agent.sh', `
#!/bin/sh
docker pull registry.example.com/agent:2
»docker run -d --name agent --restart always -v /:/host registry.example.com/agent:2
`),
      bad('Makefile', `
IMAGE = registry.example.com/build:1

package:
»	docker run --rm --privileged -v $(PWD):/src $(IMAGE) make package
`),
      bad('docker-compose.yml', `
services:
  runner:
    image: registry.example.com/runner:4
    volumes:
»      - /var/run/docker.sock:/var/run/docker.sock
`),
      bad('compose.yaml', `
services:
  dind:
    image: registry.example.com/dind:27
»    privileged: true
`),
      bad('scripts/install-docker.sh', `
#!/bin/bash
apt-get install -y docker.io
systemctl enable --now docker
»sudo chmod 666 /var/run/docker.sock
`),
      bad('roles/docker/tasks/main.yml', `
- name: let the app talk to docker
  ansible.builtin.file:
    path: /var/run/docker.sock
»    mode: '0666'
`),
      bad('runner/start.py', `
import docker

client = docker.from_env()

def start(image):
    return client.containers.run(
        image,
        detach=True,
»        privileged=True,
    )
`),
    ],
    good: [
      good('scripts/share-docker.sh', `
#!/bin/sh
ssh -nNT -L /tmp/docker.sock:/var/run/docker.sock deploy@docker.example.com &
`),
      good('ci/config.toml', `
[[runners]]
  name = "shop"
  executor = "docker"
  [runners.docker]
    image = "registry.example.com/builder:2"
    privileged = false
    volumes = ["/cache", "/srv/packages:/packages:ro"]
`),
      good('scripts/fix-docker.sh', `
#!/bin/sh
sudo chown root:docker /var/run/docker.sock
docker ps
`),
      good('podman/api.service', `
[Service]
ExecStart=/usr/bin/podman system service --time=0 unix:///run/podman/podman.sock
Restart=always
`),
      good('etc/docker/daemon.json', `
{
  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"],
  "tlsverify": true,
  "tlscacert": "/etc/docker/ca.pem",
  "tlscert": "/etc/docker/server.pem",
  "tlskey": "/etc/docker/server-key.pem"
}
`),
      good('scripts/run-agent.sh', `
#!/bin/sh
docker run -d --name agent --restart always --cap-drop ALL -v /srv/agent:/data:ro registry.example.com/agent:2
`),
      good('docker-compose.yml', `
services:
  runner:
    image: registry.example.com/runner:4
    privileged: false
    environment:
      DOCKER_HOST: tcp://docker-proxy:2376
    volumes:
      - ./work:/work
`),
      good('scripts/install-docker.sh', `
#!/bin/bash
apt-get install -y docker.io
chmod 660 /var/run/docker.sock
chgrp docker /var/run/docker.sock
docker run --rm --privileged multiarch/qemu-user-static --reset -p yes
`),
      good('runner/start.py', `
import docker

client = docker.from_env()

def start(image):
    return client.containers.run(image, detach=True, privileged=False, cap_drop=["ALL"])
`),
    ],
  },

  'colosseum-h-005': { // CDK: the walls themselves
    bad: [
      bad('roles/debug/tasks/main.yml', `
- name: debugger
  community.docker.docker_container:
    name: debugger
    image: registry.example.com/debugger:1
»    ipc_mode: host
`),
      bad('org.example.Shop.yml', `
app-id: org.example.Shop
runtime: org.freedesktop.Platform
command: shop
finish-args:
  - --share=network
»  - --filesystem=host
`),
      bad('snap/snapcraft.yaml', `
name: shop
base: core24
»confinement: devmode
grade: devel
`),
      bad('etc/pve/lxc/102.conf', `
arch: amd64
hostname: media
»lxc.apparmor.profile: unconfined
`),
      bad('scripts/start-db.sh', `
#!/bin/sh
»docker run -d --name db --security-opt seccomp=unconfined registry.example.com/db:8
`),
      bad('docker-compose.yml', `
services:
  browser:
    image: registry.example.com/browser:120
    security_opt:
»      - apparmor:unconfined
`),
      bad('k8s/legacy.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: legacy
  annotations:
»    container.apparmor.security.beta.kubernetes.io/app: unconfined
spec:
  containers:
    - name: app
      image: registry.example.com/legacy:1
`),
      bad('k8s/worker.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  securityContext:
    seccompProfile:
»      type: Unconfined
  containers:
    - name: worker
      image: registry.example.com/worker:1
`),
      bad('k8s/nested.yaml', `
spec:
  containers:
    - name: nested
      image: registry.example.com/nested:1
      securityContext:
»        procMount: Unmasked
`),
      bad('k8s/sidecar.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
»  shareProcessNamespace: true
  containers:
    - name: web
      image: registry.example.com/web:1
    - name: helper
      image: registry.example.com/helper:1
`),
      bad('scripts/train.sh', `
#!/bin/bash
»docker run --rm --ipc=host -v "$PWD:/work" registry.example.com/train:2 python train.py
`),
    ],
    good: [
      good('roles/debug/tasks/main.yml', `
- name: debugger
  community.docker.docker_container:
    name: debugger
    image: registry.example.com/debugger:1
    ipc_mode: private
`),
      good('org.example.Shop.yml', `
app-id: org.example.Shop
runtime: org.freedesktop.Platform
command: shop
finish-args:
  - --share=network
  - --filesystem=xdg-download
`),
      good('snap/snapcraft.yaml', `
name: shop
base: core24
confinement: strict
grade: stable
`),
      good('scripts/start-db.sh', `
#!/bin/sh
docker run -d --name db --security-opt seccomp=/etc/docker/db-seccomp.json --security-opt no-new-privileges registry.example.com/db:8
`),
      good('k8s/worker.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  shareProcessNamespace: false
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: worker
      image: registry.example.com/worker:1
      securityContext:
        procMount: Default
        appArmorProfile:
          type: RuntimeDefault
`),
      good('docker-compose.yml', `
services:
  browser:
    image: registry.example.com/browser:120
    shm_size: 1gb
    security_opt:
      - no-new-privileges:true
      - seccomp:./browser-seccomp.json
`),
    ],
  },

  'colosseum-h-006': { // trivy-operator
    bad: [
      bad('services/print/Dockerfile', `
FROM node:22-slim
WORKDIR /app
USER node
COPY . .
RUN npm ci
USER root
RUN apt-get update && apt-get install -y cups
»CMD ["node", "server.js"]
`),
      bad('trivy.yaml', `
»exit-code: 0
severity:
  - CRITICAL
`),
      bad('k8s/trivy-operator.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: trivy-operator
spec:
  template:
    spec:
      containers:
        - name: trivy-operator
          image: registry.example.com/trivy-operator:0.22
          env:
            - name: OPERATOR_NAMESPACE
              value: security
            - name: OPERATOR_VULNERABILITY_SCANNER_ENABLED
»              value: "false"
`),
      bad('worker/Dockerfile', `
FROM alpine:3.20
RUN apk add --no-cache git
»RUN git clone https://build:Example-Passw0rd-1@git.example.com/shop/worker.git /src
USER nobody
CMD ["/src/run"]
`),
      bad('.gitlab-ci.yml', `
include:
  - template: Jobs/Container-Scanning.gitlab-ci.yml
variables:
»  CONTAINER_SCANNING_DISABLED: "true"
`),
      bad('ci/image.sh', `
#!/bin/sh
»docker build --build-arg NPM_TOKEN="$NPM_TOKEN" -t registry.example.com/shop:$TAG .
docker push registry.example.com/shop:$TAG
`),
      bad('Dockerfile', `
FROM node:22-slim
WORKDIR /app
»ARG NPM_TOKEN
RUN npm config set //npm.example.com/:_authToken=$NPM_TOKEN
COPY package.json .
RUN npm install
USER node
CMD ["node", "server.js"]
`),
      bad('api/Dockerfile', `
FROM python:3.13-slim
»ENV APP_ENV=production DATABASE_PASSWORD=Example-Passw0rd-1
COPY . /app
USER app
CMD ["python", "/app/main.py"]
`),
      bad('deploy/Dockerfile', `
FROM alpine:3.21
RUN apk add --no-cache git openssh-client
»COPY id_rsa /root/.ssh/id_rsa
RUN git clone git@git.example.com:shop/app.git && rm /root/.ssh/id_rsa
USER nobody
ENTRYPOINT ["/app/run"]
`),
      bad('web/Dockerfile', `
FROM node:22-slim
WORKDIR /app
»COPY package.json .env ./
RUN npm ci
USER node
CMD ["npm", "start"]
`),
      bad('worker/Dockerfile', `
FROM python:3.13-slim
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . /app
»CMD ["python", "/app/worker.py"]
`),
      bad('.github/workflows/scan.yml', `
jobs:
  scan:
    steps:
      - uses: aquasecurity/trivy-action@0.33.1
        with:
          image-ref: registry.example.com/shop:latest
          severity: CRITICAL,HIGH
»          exit-code: '0'
`),
      bad('ci/build.sh', `
#!/bin/sh
docker build -t registry.example.com/shop:$TAG .
»trivy image --severity HIGH,CRITICAL registry.example.com/shop:$TAG || true
docker push registry.example.com/shop:$TAG
`),
      bad('trivy-operator/values.yaml', `
operator:
  replicas: 1
»  vulnerabilityScannerEnabled: false
  configAuditScannerEnabled: true
`),
      bad('infra/ecr.tf', `
resource "aws_ecr_repository" "shop" {
  name = "shop"
  image_scanning_configuration {
»    scan_on_push = false
  }
}
`),
      bad('.gitlab-ci.yml', `
container_scanning:
  stage: test
  script:
    - trivy image --exit-code 1 $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
»  allow_failure: true
`),
    ],
    good: [
      good('services/print/Dockerfile', `
FROM node:22-slim
WORKDIR /app
USER root
RUN apt-get update && apt-get install -y cups
USER node
COPY . .
RUN npm ci
CMD ["node", "server.js"]
`),
      good('trivy.yaml', `
exit-code: 1
severity:
  - HIGH
  - CRITICAL
`),
      good('k8s/trivy-operator.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: trivy-operator
spec:
  template:
    spec:
      containers:
        - name: trivy-operator
          image: registry.example.com/trivy-operator:0.22
          env:
            - name: OPERATOR_NAMESPACE
              value: security
            - name: OPERATOR_VULNERABILITY_SCANNER_ENABLED
              value: "true"
`),
      good('worker/Dockerfile', `
FROM alpine:3.20
RUN apk add --no-cache git
RUN --mount=type=secret,id=git git clone https://git.example.com/shop/worker.git /src
USER nobody
CMD ["/src/run"]
`),
      good('ci/image.sh', `
#!/bin/sh
docker build --build-arg NODE_VERSION=22 --secret id=npmrc,src=$HOME/.npmrc -t registry.example.com/shop:$TAG .
`),
      good('Dockerfile', `
FROM node:22-slim
WORKDIR /app
ARG NODE_ENV=production
ENV TOKENIZERS_PARALLELISM=false DB_PASSWORD_FILE=/run/secrets/db_password
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
COPY .env.example ./.env.example
COPY . .
USER node
CMD ["node", "server.js"]
`),
      good('deploy/Dockerfile', `
FROM alpine:3.21
RUN apk add --no-cache git openssh-client
COPY deploy/known_hosts /etc/ssh/ssh_known_hosts
COPY certs/ca-bundle.pem /etc/ssl/certs/
RUN --mount=type=ssh git clone git@git.example.com:shop/app.git
USER 10001
ENTRYPOINT ["/app/run"]
`),
      good('.github/workflows/scan.yml', `
jobs:
  scan:
    steps:
      - uses: aquasecurity/trivy-action@0.33.1
        with:
          image-ref: registry.example.com/shop:latest
          severity: CRITICAL,HIGH
          exit-code: '1'
`),
      good('ci/build.sh', `
#!/bin/sh
trivy image --exit-code 1 --severity HIGH,CRITICAL registry.example.com/shop:$TAG
docker push registry.example.com/shop:$TAG
rm -f report.json || true
`),
    ],
  },

  'colosseum-h-007': { // Kubescape
    bad: [
      bad('policy/no-privileged.yaml', `
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: no-privileged
spec:
»  validationFailureAction: Audit
`),
      bad('k8s/login.json', `
{
  "apiVersion": "v1",
  "kind": "Secret",
  "metadata": { "name": "login" },
»  "stringData": { "password": "Example-Passw0rd-1" }
}
`),
      bad('k8s/export.yaml', `
apiVersion: v1
data:
  LOG_LEVEL: info
»  smtp_password: Example-Passw0rd-1
kind: ConfigMap
metadata:
  name: settings
`),
      bad('infra/ingress.tf', `
»resource "kubernetes_ingress_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    rule {
      host = "web.example.com"
    }
  }
}
`),
      bad('k8s/route.yaml', `
apiVersion: route.openshift.io/v1
»kind: Route
metadata:
  name: shop
spec:
  host: shop.example.com
  to:
    kind: Service
    name: shop
`),
      bad('k8s/gateway.yaml', `
apiVersion: gateway.networking.k8s.io/v1
»kind: Gateway
metadata:
  name: shop
spec:
  gatewayClassName: nginx
  listeners:
  - name: http
    protocol: HTTP
    port: 80
`),
      bad('scripts/install-db.sh', `
#!/bin/sh
helm upgrade --install db oci://registry.example.com/charts/mysql \\
  --namespace shop \\
»  --set auth.rootPassword=Example-Passw0rd-1
`),
      bad('scripts/openshift.sh', `
#!/bin/sh
»oc adm policy add-scc-to-user privileged -z agent -n shop
`),
      bad('k8s/policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api
spec:
  podSelector: {}
  ingress:
  - from:
    - ipBlock:
»        cidr: 0.0.0.0/0
`),
      bad('k8s/api.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: api
spec:
  containers:
    - name: api
      image: registry.example.com/api:3
      env:
        - name: LOG_LEVEL
          value: info
        - name: DB_PASSWORD
»          value: Example-Passw0rd-1
`),
      bad('k8s/settings.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
data:
  region: north
»  smtp_password: Example-Passw0rd-1
`),
      bad('k8s/shop.yaml', `
apiVersion: apps/v1
»kind: Deployment
metadata:
  name: shop
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: shop
          image: registry.example.com/shop:5.2.1
          ports:
            - containerPort: 8080
`),
      bad('k8s/db-secret.yaml', `
apiVersion: v1
kind: Secret
metadata:
  name: db
  labels:
    app: shop
type: Opaque
»data:
  username: c2hvcA==
  password: RXhhbXBsZS1QYXNzdzByZC0x
`),
      bad('overlays/prod/kustomization.yaml', `
resources:
  - ../../base
secretGenerator:
  - name: payments
    literals:
»      - api-key=Example-Passw0rd-1
`),
      bad('scripts/bootstrap.sh', `
#!/bin/sh
kubectl create namespace shop
»kubectl -n shop create secret generic db --from-literal=password=Example-Passw0rd-1
`),
      bad('k8s/namespace.yaml', `
apiVersion: v1
kind: Namespace
metadata:
  name: shop
  labels:
»    pod-security.kubernetes.io/enforce: privileged
`),
      bad('k8s/ingress.yaml', `
apiVersion: networking.k8s.io/v1
»kind: Ingress
metadata:
  name: shop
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
                name: shop
                port:
                  number: 80
`),
      bad('k8s/ingress-shop.yaml', `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
»    nginx.ingress.kubernetes.io/ssl-redirect: "false"
spec:
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
`),
      bad('k8s/network-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db
spec:
  podSelector:
    matchLabels:
      app: db
  policyTypes: ["Ingress"]
  ingress:
»    - {}
`),
      bad('etc/kubernetes/enc.yaml', `
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
»      - identity: {}
      - aescbc:
          keys:
            - name: key1
              secret: RXhhbXBsZS1QYXNzdzByZC0x
`),
    ],
    good: [
      good('policy/no-privileged.yaml', `
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: no-privileged
spec:
  validationFailureAction: Enforce
`),
      good('k8s/login.json', `
{
  "apiVersion": "v1",
  "kind": "Secret",
  "metadata": { "name": "login" },
  "stringData": { "password": "\${LOGIN_PASSWORD}" }
}
`),
      good('infra/ingress.tf', `
resource "kubernetes_ingress_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    tls {
      hosts       = ["web.example.com"]
      secret_name = "web-tls"
    }
    rule {
      host = "web.example.com"
    }
  }
}
`),
      good('k8s/route.yaml', `
apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: shop
spec:
  host: shop.example.com
  tls:
    termination: edge
  to:
    kind: Service
    name: shop
`),
      good('scripts/install-db.sh', `
#!/bin/sh
helm upgrade --install db oci://registry.example.com/charts/mysql \\
  --namespace shop \\
  --set auth.existingSecret=shop-db
`),
      good('k8s/api.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: api
spec:
  containers:
    - name: api
      image: registry.example.com/api:3
      env:
        - name: DB_PASSWORD_FILE
          value: /run/secrets/db
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef: { name: db, key: password }
        - name: TOKEN_LIFETIME
          value: "3600"
`),
      good('k8s/shop.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  template:
    spec:
      containers:
        - name: shop
          image: registry.example.com/shop:5.2.1
          resources:
            requests: { memory: 128Mi, cpu: 100m }
            limits:
              memory: 256Mi
              cpu: 500m
`),
      good('k8s/db-secret.yaml', `
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: db
spec:
  secretStoreRef:
    name: vault
    kind: ClusterSecretStore
  data:
    - secretKey: password
      remoteRef:
        key: shop/db
`),
      good('charts/shop/templates/secret.yaml', `
apiVersion: v1
kind: Secret
metadata:
  name: {{ .Release.Name }}-db
type: Opaque
data:
  password: {{ .Values.db.password | b64enc | quote }}
  ca.crt: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t
`),
      good('k8s/namespace.yaml', `
apiVersion: v1
kind: Namespace
metadata:
  name: shop
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/warn: restricted
`),
      good('k8s/ingress.yaml', `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
spec:
  ingressClassName: nginx
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
`),
      good('k8s/network-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: shop
  egress:
    - {}
`),
      good('etc/kubernetes/enc.yaml', `
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - kms:
          apiVersion: v2
          name: cluster-kms
          endpoint: unix:///var/run/kms.sock
      - identity: {}
`),
    ],
  },

  'colosseum-i-001': { // PEASS-ng
    bad: [
      bad('roles/tools/tasks/rights.yml', `
- name: tools for the support team
  ansible.builtin.file:
    path: "{{ item }}"
»    mode: u+s
  loop:
    - /usr/bin/vim
    - /usr/bin/find
`),
      bad('roles/tools/tasks/open.yml', `
- name: let everyone add jobs
  ansible.builtin.file:
    path: "{{ item }}"
»    mode: "0777"
  loop:
    - /etc/cron.d
    - /usr/local/bin
`),
      bad('scripts/easy.sh', `
#!/bin/sh
»chown -R shop:shop /etc/systemd/system
`),
      bad('var/spool/cron/crontabs/root', `
# m h dom mon dow command
»*/10 * * * * /home/shop/bin/sync.sh
0 4 * * * /usr/local/sbin/tidy.sh
`),
      bad('etc/rc.local', `
#!/bin/sh
»/home/shop/start.sh &
exit 0
`),
      bad('roles/report/tasks/main.yml', `
- name: report program
  ansible.builtin.copy:
    src: report
    dest: /opt/shop/report
    owner: root
»    mode: '4755'
`),
      bad('roles/shell/tasks/main.yml', `
- name: helper for the support team
  ansible.builtin.file:
    path: /usr/local/bin/support.sh
    owner: root
»    mode: u+s,g+x
`),
      bad('installer/helper.go', `
package main

func install(path string) error {
»	return exec.Command("chmod", "4755", "/usr/local/bin/shop-helper.sh").Run()
}
`),
      bad('puppet/manifests/helper.pp', `
file { '/usr/local/bin/helper.sh':
  ensure => file,
  owner  => 'root',
»  mode   => '4755',
}
`),
      bad('roles/backup/tasks/main.yml', `
- name: Install the backup job
  ansible.builtin.copy:
    src: backup
    dest: /etc/cron.d/backup
    owner: root
»    mode: "0777"
`),
      bad('src/restart.c', `
#include <stdlib.h>
#include <unistd.h>

int main(void) {
»  setuid(0);
  system("systemctl restart shop");
  return 0;
}
`),
      bad('etc/supervisor/conf.d/shop.conf', `
[program:shop]
»command=/home/shop/app/run.sh
user=root
autostart=true
`),
      bad('scripts/fix-permissions.sh', `
#!/bin/sh
»sudo chmod -R 777 /
`),
      bad('roles/report/tasks/main.yml', `
- name: nightly report
  ansible.builtin.cron:
    name: report
    user: root
    minute: "0"
    hour: "2"
»    job: /home/shop/report.sh
`),
      bad('packaging/postinst', `
#!/bin/sh
set -e
chown root:root /opt/shop/bin/print-label
»chmod 4755 /opt/shop/bin/print-label
`),
      bad('install.sh', `
#!/bin/bash
cp backup.sh /usr/local/bin/backup.sh
chown root:root /usr/local/bin/backup.sh
»chmod u+s /usr/local/bin/backup.sh
`),
      bad('Dockerfile', `
FROM debian:12
RUN apt-get update && apt-get install -y python3
»RUN chmod 4755 /usr/bin/python3
USER app
`),
      bad('roles/tools/tasks/main.yml', `
- name: install the helper
  ansible.builtin.copy:
    src: helper.sh
    dest: /usr/local/bin/helper.sh
    owner: root
»    mode: '4755'
`),
      bad('etc/cron.d/cleanup', `
SHELL=/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
»*/5 * * * * root /home/deploy/cleanup.sh >> /var/log/cleanup.log 2>&1
`),
      bad('setup/schedule.sh', `
#!/bin/sh
»echo "0 3 * * * root bash /tmp/rotate.sh" >> /etc/crontab
`),
      bad('systemd/shop.service', `
[Unit]
Description=Shop server
After=network.target

[Service]
»ExecStart=/usr/bin/python3 /home/pi/shop/server.py
Restart=always

[Install]
WantedBy=multi-user.target
`),
      bad('.bash_profile', `
export EDITOR=nano
»export PATH=.:$PATH
`),
      bad('etc/crontab', `
SHELL=/bin/bash
»PATH=/home/deploy/bin:/usr/sbin:/usr/bin:/sbin:/bin
17 * * * * root run-parts --report /etc/cron.hourly
`),
      bad('scripts/fix-permissions.sh', `
#!/bin/sh
# make editing easier
»chmod 666 /etc/passwd
systemctl restart shop
`),
    ],
    good: [
      good('roles/tools/tasks/rights.yml', `
- name: folders of the shop
  ansible.builtin.file:
    path: "{{ item }}"
    state: directory
    mode: "0777"
  loop:
    - /srv/shop/upload
    - /srv/shop/cache
- name: jobs
  ansible.builtin.file:
    path: "{{ item }}"
    mode: "0644"
  loop:
    - /etc/cron.d/shop
`),
      good('scripts/easy.sh', `
#!/bin/sh
chown -R root:root /etc/systemd/system
chown -R shop:shop /srv/shop /etc/shop
`),
      good('var/spool/cron/crontabs/root', `
# m h dom mon dow command
*/10 * * * * /usr/local/sbin/sync.sh /home/shop/data
0 4 * * * su shop -c /home/shop/bin/tidy.sh
`),
      good('etc/rc.local', `
#!/bin/sh
runuser -u shop -- /home/shop/start.sh &
exit 0
`),
      good('roles/report/tasks/main.yml', `
- name: report program
  ansible.builtin.copy:
    src: report
    dest: /opt/shop/report
    owner: root
    mode: '0755'
- name: shared folder of the team
  ansible.builtin.file:
    path: /srv/team
    state: directory
    mode: '2775'
`),
      good('puppet/manifests/helper.pp', `
file { '/usr/local/bin/helper.sh':
  ensure => file,
  owner  => 'root',
  mode   => '0755',
}
`),
      good('roles/backup/tasks/main.yml', `
- name: Install the backup job
  ansible.builtin.copy:
    src: backup
    dest: /etc/cron.d/backup
    owner: root
    mode: "0644"
`),
      good('src/drop.c', `
int drop(uid_t uid, gid_t gid, char **argv) {
  if (setgid(gid) != 0 || setuid(uid) != 0) return -1;
  return execv(argv[0], argv);
}
`),
      good('etc/supervisor/conf.d/shop.conf', `
[program:shop]
command=/home/shop/app/run.sh
user=shop
autostart=true
`),
      good('install.sh', `
#!/bin/bash
install -m 0755 -o root backup.sh /usr/local/sbin/backup.sh
chmod g+s /srv/shared
chmod +x /usr/local/bin/shop.sh
echo 'backup ALL=(root) NOPASSWD: /usr/local/sbin/backup.sh ""' > /etc/sudoers.d/backup
`),
      good('etc/cron.d/cleanup', `
SHELL=/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
*/5 * * * * root /usr/local/sbin/cleanup.sh > /tmp/cleanup.log 2>&1
0 2 * * * deploy /home/deploy/report.sh
0 4 * * * root tar czf /srv/backup/home.tgz /home/deploy/data
`),
      good('systemd/shop.service', `
[Unit]
Description=Shop server

[Service]
User=pi
ExecStart=/usr/bin/python3 /home/pi/shop/server.py
Restart=always

[Install]
WantedBy=multi-user.target
`),
      good('.bash_profile', `
export PATH="$HOME/.local/bin:$PATH"
export PATH=$PATH:/opt/node-v22.1/bin
export CDPATH=.:$HOME
`),
      good('scripts/fix-permissions.sh', `
#!/bin/sh
chmod 644 /etc/passwd
chmod 640 /etc/shadow
chmod -R 755 /usr/local/bin
chmod 1777 /tmp
`),
    ],
  },

  'colosseum-i-002': { // LinEnum
    bad: [
      bad('etc/ssh/sshd_config.d/10-cluster.conf', `
Port 22
»HostbasedAuthentication yes
IgnoreRhosts yes
`),
      bad('etc/pam.d/su', `
auth       sufficient pam_rootok.so
»auth       sufficient pam_wheel.so trust use_uid
account    required   pam_unix.so
`),
      bad('tools/collect.py', `
import os

def start():
    os.setsid()
»    os.umask(0)
    with open("/srv/data/list.txt", "w") as out:
        out.write("ready")
`),
      bad('conf/local.conf', `
MACHINE ?= "shopbox"
»EXTRA_IMAGE_FEATURES ?= "debug-tweaks ssh-server-openssh"
`),
      bad('k8s/db.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: db
spec:
  template:
    spec:
      containers:
        - name: db
          image: registry.example.com/postgres:17
          env:
            - name: POSTGRES_DB
              value: shop
            - name: POSTGRES_HOST_AUTH_METHOD
»              value: trust
`),
      bad('k8s/files.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: files
spec:
  template:
    spec:
      containers:
        - name: files
          image: registry.example.com/files:4
          env:
            - name: PUID
              value: "1000"
            - name: UMASK
»              value: "000"
`),
      bad('cloud/user-data', `
#cloud-config
»password: Example-Passw0rd-1
chpasswd: { expire: False }
packages:
  - nginx
`),
      bad('root/.rhosts', `
»+ +
`),
      bad('etc/pam.d/sshd', `
»auth       sufficient   pam_permit.so
account    required     pam_nologin.so
session    required     pam_unix.so
`),
      bad('ci/Dockerfile', `
FROM debian:12
RUN apt-get update && apt-get install -y openssh-server
»RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
`),
      bad('infra/vm.tf', `
resource "azurerm_linux_virtual_machine" "web" {
  name                            = "web"
  admin_username                  = "shop"
  admin_password                  = var.admin_password
»  disable_password_authentication = false
}
`),
      bad('scripts/add-user.sh', `
#!/bin/sh
»useradd -m -p "$(openssl passwd -6 Example-Passw0rd-1)" shop
`),
      bad('docker-compose.yml', `
services:
  db:
    image: mariadb:11
    environment:
»      MARIADB_ALLOW_EMPTY_ROOT_PASSWORD: "yes"
    ports: ["3306:3306"]
`),
      bad('image/etc/passwd', `
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
»support:x:0:0:Support account:/home/support:/bin/bash
shop:x:1000:1000::/home/shop:/bin/bash
`),
      bad('scripts/add-users.sh', `
#!/bin/sh
groupadd shop
»useradd -o -u 0 -g 0 -M -d /root -s /bin/bash backupadmin
`),
      bad('roles/users/tasks/main.yml', `
- name: maintenance account
  ansible.builtin.user:
    name: maint
»    uid: 0
    non_unique: true
    shell: /bin/bash
`),
      bad('image/etc/shadow', `
root:!:19700:0:99999:7:::
»guest::19700:0:99999:7:::
shop:!:19700:0:99999:7:::
`),
      bad('Dockerfile', `
FROM alpine:3.21
RUN apk add --no-cache openssh
»RUN adduser -D kiosk && passwd -d kiosk
EXPOSE 22
`),
      bad('ssh/Dockerfile', `
FROM debian:12
RUN apt-get update && apt-get install -y openssh-server
»RUN echo 'root:Example-Passw0rd-1' | chpasswd
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
`),
      bad('install/ks.cfg', `
lang en_US.UTF-8
keyboard us
»rootpw --plaintext Example-Passw0rd-1
reboot
`),
      bad('cloud/user-data.yaml', `
#cloud-config
chpasswd:
  expire: false
  list: |
»    ubuntu:Example-Passw0rd-1
`),
      bad('systemd/upload.service', `
[Service]
User=upload
»UMask=0000
ExecStart=/usr/local/bin/upload-server
`),
      bad('scripts/start.sh', `
#!/bin/bash
»umask 000
exec /opt/shop/bin/server
`),
      bad('scripts/fix-login.sh', `
#!/bin/bash
# the web panel checks passwords itself
»chmod 644 /etc/shadow
systemctl restart panel
`),
      bad('etc/pam.d/panel', `
auth     required   pam_env.so
»auth     sufficient pam_unix.so nullok try_first_pass
account  required   pam_unix.so
`),
    ],
    good: [
      good('etc/ssh/sshd_config.d/10-cluster.conf', `
Port 22
HostbasedAuthentication no
IgnoreRhosts yes
`),
      good('etc/pam.d/su', `
auth       sufficient pam_rootok.so
auth       required   pam_wheel.so use_uid
auth       required   pam_unix.so
`),
      good('tools/collect.py', `
import os

def mask():
    os.umask(0)
    os.umask(0o027)

def start():
    os.umask(0o077)
`),
      good('conf/local.conf', `
MACHINE ?= "shopbox"
EXTRA_IMAGE_FEATURES ?= "read-only-rootfs ssh-server-openssh"
`),
      good('k8s/db.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: db
spec:
  template:
    spec:
      containers:
        - name: db
          image: registry.example.com/postgres:17
          env:
            - name: POSTGRES_DB
              value: shop
            - name: POSTGRES_HOST_AUTH_METHOD
              value: scram-sha-256
`),
      good('cloud/user-data', `
#cloud-config
users:
  - name: shop
    lock_passwd: true
    ssh_authorized_keys:
      - ssh-ed25519 AAAAexample shop@example.com
ssh_pwauth: false
`),
      good('etc/pam.d/common-auth', `
auth    [success=1 default=ignore]      pam_unix.so
auth    requisite                       pam_deny.so
auth    required                        pam_permit.so
`),
      good('ci/Dockerfile', `
FROM debian:12
RUN apt-get update && apt-get install -y openssh-server
RUN sed -i 's/PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
`),
      good('infra/vm.tf', `
resource "azurerm_linux_virtual_machine" "web" {
  name                            = "web"
  admin_username                  = "shop"
  disable_password_authentication = true
}
`),
      good('image/etc/passwd', `
root:x:0:0:root:/root:/bin/bash
sync:x:4:65534:sync:/bin:/bin/sync
operator:x:11:0:operator:/root:/usr/sbin/nologin
shop:x:1000:1000::/home/shop:/bin/bash
`),
      good('scripts/add-users.sh', `
#!/bin/sh
useradd -u 1005 -m -s /bin/bash shop
echo "shop:$SHOP_PASSWORD" | chpasswd
passwd -l guest
umask 022
`),
      good('k8s/files.yaml', `
        - name: files
          image: registry.example.com/files:4
          env:
            - name: UMASK
              value: "022"
            - name: PGID
              value: "000"
`),
      good('image/etc/shadow', `
root:!:19700:0:99999:7:::
guest:*:19700:0:99999:7:::
`),
      good('install/ks.cfg', `
lang en_US.UTF-8
rootpw --lock
user --name=shop --iscrypted --password=$6$example$notarealhash
`),
      good('scripts/fix-login.sh', `
#!/bin/bash
chmod 640 /etc/shadow
chown root:shadow /etc/shadow
umask 077
`),
      good('etc/pam.d/panel', `
auth     required   pam_env.so
auth     sufficient pam_unix.so try_first_pass
account  required   pam_unix.so
`),
    ],
  },

  'colosseum-i-003': { // marshalsec
    bad: [
      bad('etc/jstatd.all.policy', `
grant codebase "file:/usr/lib/jvm/lib/tools.jar" {
»  permission java.security.AllPermission;
};
`),
      bad('k8s/api.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: registry.example.com/tomcat:9
          env:
            - name: CATALINA_OPTS
              value: -Xmx512m
            - name: JPDA_ADDRESS
»              value: "*:8000"
`),
      bad('src/main/resources/application.properties', `
spring.application.name=shop
»spring.devtools.remote.secret=Example-Passw0rd-1
server.port=8080
`),
      bad('src/main/resources/application.properties', `
spring.datasource.url=jdbc:h2:file:./data/shop
spring.h2.console.enabled=true
»spring.h2.console.settings.web-allow-others=true
`),
      bad('bin/start.sh', `
#!/bin/sh
JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.port=9010"
»JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.authenticate=false"
JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.ssl=false"
exec java $JAVA_OPTS -jar shop.jar
`),
      bad('docker-compose.yml', `
services:
  broker:
    image: registry.example.com/broker:3
    environment:
»      KAFKA_JMX_OPTS: "-Dcom.sun.management.jmxremote -Dcom.sun.management.jmxremote.authenticate=false -Dcom.sun.management.jmxremote.port=9999"
    ports: ["9999:9999"]
`),
      bad('k8s/shop.yaml', `
spec:
  containers:
    - name: shop
      image: registry.example.com/shop:5
      env:
        - name: JAVA_TOOL_OPTIONS
»          value: "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005"
`),
      bad('tomcat/setenv.sh', `
export CATALINA_PID=/run/tomcat.pid
»export JPDA_ADDRESS="0.0.0.0:8000"
export JPDA_TRANSPORT=dt_socket
`),
      bad('legacy/Dockerfile', `
FROM openjdk:8-jre
COPY app.jar /app.jar
»CMD ["java", "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005", "-jar", "/app.jar"]
`),
      bad('src/main/java/com/example/JsonConfig.java', `
package com.example;

import com.fasterxml.jackson.databind.ObjectMapper;

public class JsonConfig {
  public ObjectMapper mapper() {
    ObjectMapper mapper = new ObjectMapper();
»    mapper.enableDefaultTyping();
    return mapper;
  }
}
`),
      bad('conf/jvm.options', `
-Xms1g
-Xmx1g
»-Dcom.sun.jndi.ldap.object.trustURLCodebase=true
`),
    ],
    good: [
      good('etc/shop.policy', `
grant codebase "file:/opt/shop/lib/-" {
  permission java.net.SocketPermission "db.example.com:5432", "connect";
};
`),
      good('k8s/api.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: registry.example.com/tomcat:9
          env:
            - name: CATALINA_OPTS
              value: -Xmx512m
            - name: JPDA_ADDRESS
              value: "127.0.0.1:8000"
`),
      good('src/main/resources/application.properties', `
spring.application.name=shop
spring.devtools.restart.enabled=true
server.port=8080
`),
      good('src/main/resources/application-dev.properties', `
spring.h2.console.enabled=true
spring.h2.console.settings.web-allow-others=false
`),
      good('bin/start.sh', `
#!/bin/sh
JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.port=9010"
JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.authenticate=true -Dcom.sun.management.jmxremote.ssl=true"
exec java $JAVA_OPTS -jar shop.jar
`),
      good('bin/start-local.sh', `
#!/bin/sh
exec java -Dcom.sun.management.jmxremote.host=127.0.0.1 \\
  -Dcom.sun.management.jmxremote.port=9010 \\
  -Dcom.sun.management.jmxremote.authenticate=false -jar shop.jar
`),
      good('docker-compose.dev.yml', `
services:
  shop:
    image: eclipse-temurin:21
    command: java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:5005 -jar shop.jar
`),
      good('src/main/java/com/example/JsonConfig.java', `
package com.example;

import com.fasterxml.jackson.databind.ObjectMapper;

public class JsonConfig {
  public ObjectMapper mapper() {
    ObjectMapper mapper = new ObjectMapper();
    mapper.registerSubtypes(Card.class, Transfer.class);
    return mapper;
  }
}
`),
    ],
  },

  'colosseum-i-004': { // pspy
    bad: [
      bad('Library/LaunchDaemons/com.example.dump.plist', `
<plist version="1.0">
<dict>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/mysqldump</string>
    <string>-uroot</string>
»    <string>-pExample-Passw0rd-1</string>
    <string>shop</string>
  </array>
</dict>
</plist>
`),
      bad('deploy/restart.bat', `
@echo off
»plink.exe -batch deploy@web1.example.com -pw Example-Passw0rd-1 "systemctl restart shop"
`),
      bad('k8s/dump.yaml', `
apiVersion: batch/v1
kind: Job
metadata:
  name: dump
spec:
  template:
    spec:
      containers:
        - name: dump
          image: registry.example.com/mariadb:11
          command:
            - mysqldump
            - --host=db
            - -ushop
»            - -pExample-Passw0rd-1
            - shop
`),
      bad('tools/push.py', `
import subprocess

def push(user, password):
»    subprocess.run(["docker", "login", "-u", user, "-p", password, "registry.example.com"], check=True)
`),
      bad('scripts/dump.sh', `
#!/bin/sh
»mysqldump \\
  -h db.example.com \\
  -u backup \\
  -p"$DB_PASSWORD" \\
  --single-transaction shop | gzip > shop.sql.gz
`),
      bad('scripts/reload.exp', `
#!/usr/bin/expect
spawn ssh admin@192.0.2.10
expect "password:"
»send "Example-Passw0rd-1\\r"
expect "#"
`),
      bad('android/sign.sh', `
#!/bin/sh
»keytool -genkeypair -alias shop -keystore shop.jks \\
  -storepass Example-Passw0rd-1 -keypass Example-Passw0rd-1 \\
  -dname "CN=shop"
`),
      bad('scripts/power.sh', `
#!/bin/sh
»ipmitool -I lanplus -H 192.0.2.10 -U admin -P "$BMC_PASSWORD" chassis power status
`),
      bad('scripts/start-db.sh', `
#!/bin/sh
»docker run -d --name db \\
  -e MYSQL_ROOT_PASSWORD=Example-Passw0rd-1 \\
  -v db:/var/lib/mysql \\
  mysql:8.4
`),
      bad('scripts/upload.sh', `
#!/bin/sh
»lftp -u "$FTP_USER,$FTP_PASSWORD" -e "mirror -R dist /htdocs; quit" ftp.example.com
`),
      bad('scripts/first-start.sh', `
#!/bin/bash
/opt/search/bin/search start --accept-license \\
  --no-prompt
»/opt/search/bin/search user add anna --role admin --password 'Example-Passw0rd-1'
`),
      bad('scripts/backup-db.sh', `
#!/bin/bash
set -e
DAY=$(date +%F)
»mysqldump -u backup -p$DB_PASSWORD shop | gzip > /srv/backup/shop-$DAY.sql.gz
`),
      bad('tools/export.py', `
import subprocess

def export(host, user, password, name):
    with open(name + '.sql', 'w') as out:
»        subprocess.run(['mysqldump', '-h', host, '-u', user, f'-p{password}', name], stdout=out, check=True)
`),
      bad('admin/backup.php', `
<?php
$file = '/srv/backup/shop.sql';
»exec("mysqldump --user={$user} --password={$pass} shop > {$file}");
`),
      bad('deploy/push.sh', `
#!/bin/sh
»sshpass -p 'Example-Passw0rd-1' scp build.tar.gz deploy@web.example.com:/srv/www/
`),
      bad('.gitlab-ci.yml', `
build:
  script:
»    - docker login -u "$REGISTRY_USER" -p "$REGISTRY_PASSWORD" registry.example.com
    - docker push registry.example.com/shop:latest
`),
      bad('ops/check.sh', `
#!/bin/sh
»redis-cli -h cache.example.com -a Example-Passw0rd-1 ping
`),
      bad('ops/reindex.sh', `
#!/bin/bash
»curl -s -u elastic:Example-Passw0rd-1 -X POST https://search.example.com:9200/shop/_refresh
`),
      bad('etc/cron.d/pg-backup', `
MAILTO=ops@example.com
»30 2 * * * postgres PGPASSWORD=Example-Passw0rd-1 pg_dump -h db.example.com shop > /srv/backup/shop.sql
`),
      bad('etc/fstab', `
UUID=0a1b2c3d /      ext4  defaults 0 1
»//files.example.com/shop /mnt/shop cifs username=shop,password=Example-Passw0rd-1,uid=1000 0 0
`),
    ],
    good: [
      good('Library/LaunchDaemons/com.example.dump.plist', `
<plist version="1.0">
<dict>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/mysqldump</string>
    <string>--defaults-extra-file=/Library/Shop/login.cnf</string>
    <string>-P3307</string>
    <string>-p8080</string>
    <string>shop</string>
  </array>
</dict>
</plist>
`),
      good('deploy/restart.bat', `
@echo off
plink.exe -batch -i %USERPROFILE%\\keys\\deploy.ppk deploy@web1.example.com "systemctl restart shop"
net use Z: \\\\files.example.com\\team /persistent:no
`),
      good('k8s/dump.yaml', `
          command:
            - mysqldump
            - --defaults-extra-file=/etc/dump/login.cnf
            - --host=db
            - -P3307
            - shop
        - name: web
          command:
            - web
            - -p8080
`),
      good('tools/push.py', `
import subprocess

def push(user, password):
    subprocess.run(["docker", "login", "-u", user, "--password-stdin", "registry.example.com"], input=password.encode(), check=True)
`),
      good('android/sign.sh', `
#!/bin/sh
keytool -genkeypair -alias shop -keystore shop.jks \\
  -storepass:env STORE_PASSWORD -dname "CN=shop"
keytool -importcert -noprompt -file ca.crt -keystore "$JAVA_HOME/lib/security/cacerts" -storepass changeit
`),
      good('scripts/start-db.sh', `
#!/bin/sh
docker run -d --name db \\
  -e MYSQL_ROOT_PASSWORD_FILE=/run/secrets/db \\
  -v db:/var/lib/mysql \\
  mysql:8.4
`),
      good('scripts/first-start.sh', `
#!/bin/bash
adduser --disabled-password --gecos "" shop
/opt/search/bin/search user add anna --role admin --password-file /run/secrets/anna
/opt/search/bin/search login --ask-password --user anna
`),
      good('scripts/backup-db.sh', `
#!/bin/bash
set -e
mysqldump --defaults-extra-file=/etc/backup/my.cnf shop | gzip > /srv/backup/shop.sql.gz
mkdir -p /srv/backup/old
docker run -d --name mysql -p 3306:3306 mysql:8.4
docker run -d --name mongo -p 27017:27017 mongo:8
`),
      good('deploy/push.sh', `
#!/bin/sh
sshpass -f /run/secrets/deploy_password scp build.tar.gz deploy@web.example.com:/srv/www/
echo "$REGISTRY_PASSWORD" | docker login -u "$REGISTRY_USER" --password-stdin registry.example.com
mysql -u root -p shop < schema.sql
`),
      good('etc/cron.d/pg-backup', `
MAILTO=ops@example.com
PGPASSFILE=/var/lib/postgresql/.pgpass
30 2 * * * postgres pg_dump -h db.example.com shop > /srv/backup/shop.sql
`),
      good('etc/fstab', `
//files.example.com/shop /mnt/shop cifs credentials=/etc/samba/shop.cred,uid=1000 0 0
`),
      good('ops/reindex.sh', `
#!/bin/bash
curl -s --netrc-file /etc/shop/netrc -X POST https://search.example.com:9200/shop/_refresh
curl -s -u "$SEARCH_USER:$SEARCH_PASSWORD" https://search.example.com:9200/
`),
    ],
  },

  'colosseum-i-005': { // Traitor
    bad: [
      bad('installer/docker.py', `
import subprocess

def allow(user):
»    subprocess.run(["usermod", "-aG", "docker", user], check=True)
`),
      bad('etc/systemd/system/runner.service', `
[Service]
User=gitlab-runner
»SupplementaryGroups=docker
ExecStart=/usr/bin/gitlab-runner run
`),
      bad('scripts/setup-ci.sh', `
#!/bin/bash
apt-get install -y docker.io jenkins
»usermod -aG docker jenkins
systemctl restart jenkins
`),
      bad('image/etc/group', `
root:x:0:
sudo:x:27:admin
»docker:x:998:www-data
`),
      bad('scripts/install.sh', `
#!/bin/sh
curl -fsSL https://get.example.com/docker.sh -o docker.sh && sh docker.sh
»sudo usermod -aG docker $USER
`),
      bad('roles/docker/tasks/main.yml', `
- name: add the app account
  ansible.builtin.user:
    name: shop
»    groups: docker
    append: true
`),
      bad('cloud/user-data.yaml', `
#cloud-config
users:
  - name: shop
    groups:
      - users
»      - docker
    shell: /bin/bash
`),
      bad('Dockerfile', `
FROM python:3.13
»RUN setcap cap_setuid+ep /usr/local/bin/python3.13
USER 1000
`),
      bad('etc/polkit-1/rules.d/50-units.rules', `
»polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units") {
        return polkit.Result.YES;
    }
});
`),
      bad('etc/polkit-1/localauthority/50-local.d/everything.pkla', `
[Allow everything]
Identity=unix-user:*
Action=*
»ResultAny=yes
ResultActive=yes
`),
    ],
    good: [
      good('installer/groups.py', `
import subprocess

def allow(user):
    subprocess.run(["usermod", "-aG", "video", user], check=True)
`),
      good('etc/systemd/system/web.service', `
[Service]
User=shop
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/web
`),
      good('scripts/setup-ci.sh', `
#!/bin/bash
apt-get install -y docker.io jenkins
groupadd -f docker
usermod -aG shop,video jenkins
setcap cap_net_bind_service=+ep /usr/local/bin/shop-server
setcap cap_setuid+ep /usr/bin/newuidmap
`),
      good('image/etc/group', `
root:x:0:
docker:x:998:
shadow:x:42:
`),
      good('roles/docker/tasks/main.yml', `
- name: add the app account
  ansible.builtin.user:
    name: shop
    groups: video
    append: true
- name: packages
  ansible.builtin.package:
    name:
      - docker
      - curl
`),
      good('etc/polkit-1/rules.d/50-units.rules', `
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") == "shop.service" &&
        subject.isInGroup("shop-admins")) {
        return polkit.Result.YES;
    }
});
`),
    ],
  },

  'colosseum-i-006': { // Sudo_Killer
    bad: [
      bad('nixos/configuration.nix', `
{ config, pkgs, ... }:
{
  users.users.shop.extraGroups = [ "wheel" ];
»  security.sudo.wheelNeedsPassword = false;
}
`),
      bad('etc/sudoers.d/deploy', `
# deploy account
»deploy ALL=(ALL) NOPASSWD: ALL
`),
      bad('.devcontainer/Dockerfile', `
FROM debian:12
RUN useradd -m -s /bin/bash dev
»RUN echo "dev ALL=(root) NOPASSWD:ALL" > /etc/sudoers.d/dev && chmod 0440 /etc/sudoers.d/dev
`),
      bad('cloud/user-data.yaml', `
#cloud-config
users:
  - name: ops
»    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    shell: /bin/bash
`),
      bad('roles/sudo/tasks/main.yml', `
- name: rights for the runner
  community.general.sudoers:
    name: runner
    user: runner
»    commands: ALL
`),
      bad('etc/sudoers', `
Defaults env_reset
root    ALL=(ALL:ALL) ALL
»editor  ALL=(root) NOPASSWD: /usr/bin/vim, /usr/bin/less
`),
      bad('etc/sudoers.d/editors', `
User_Alias WRITERS = anna, ben
»Cmnd_Alias EDITORS = /usr/bin/nano, /usr/bin/vim
WRITERS ALL = (root) NOPASSWD: EDITORS
`),
      bad('etc/sudoers.d/web', `
»www-data ALL=(root) NOPASSWD: /usr/bin/systemctl restart *
`),
      bad('etc/sudoers.d/scripts', `
»backup ALL=(ALL) NOPASSWD: /home/backup/run.sh
`),
      bad('etc/sudoers.d/env', `
»Defaults env_keep += "LD_PRELOAD LD_LIBRARY_PATH"
`),
      bad('scripts/prepare.sh', `
#!/bin/sh
»echo 'Defaults !authenticate' >> /etc/sudoers
`),
      bad('etc/doas.conf', `
permit persist :wheel
»permit nopass keepenv shop
`),
    ],
    good: [
      good('nixos/configuration.nix', `
{ config, pkgs, ... }:
{
  users.users.shop.extraGroups = [ "wheel" ];
  security.sudo.wheelNeedsPassword = true;
}
`),
      good('etc/sudoers.d/deploy', `
deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop.service, /usr/local/sbin/shop-reload ""
%admin ALL=(ALL) ALL
`),
      good('etc/sudoers', `
Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults env_keep += "LANG LC_ALL EDITOR"
Defaults timestamp_timeout=5
root    ALL=(ALL:ALL) ALL
%sudo   ALL=(ALL:ALL) ALL
`),
      good('cloud/user-data.yaml', `
#cloud-config
users:
  - name: ops
    sudo: ["ALL=(root) NOPASSWD: /usr/bin/journalctl -u shop.service"]
    shell: /bin/bash
`),
      good('etc/sudoers.d/operators', `
Cmnd_Alias SHELLS = /usr/bin/sh, /usr/bin/bash
Cmnd_Alias SHOP = /usr/bin/systemctl restart shop.service
%operators ALL = (root) SHOP, !SHELLS
`),
      good('etc/doas.conf', `
permit persist :wheel
permit nopass shop as root cmd /usr/sbin/rcctl args restart shop
`),
    ],
  },

  'colosseum-i-007': { // Chainbreaker
    bad: [
      bad('Shop/Login.swift', `
import Foundation

func remember(name: String, password: String) {
    UserDefaults.standard.set(name, forKey: "name")
»    UserDefaults.standard.set(password, forKey: "password")
}
`),
      bad('Shop/Settings.swift', `
import SwiftUI

struct Settings: View {
»    @AppStorage("apiToken") private var token = ""
    var body: some View { SecureField("Token", text: $token) }
}
`),
      bad('ci/import-cert.sh', `
#!/bin/bash
set -e
»security create-keychain -p "Example-Passw0rd-1" build.keychain
security default-keychain -s build.keychain
`),
      bad('.github/workflows/mac.yml', `
jobs:
  sign:
    runs-on: macos-15
    steps:
      - run: |
          security import cert.p12 -k build.keychain -P "$CERT_PASSWORD" -T /usr/bin/codesign
»          security unlock-keychain -p "" build.keychain
`),
      bad('fastlane/Fastfile', `
lane :release do
»  create_keychain(
    name: "build",
    password: "Example-Passw0rd-1",
    unlock: true
  )
end
`),
      bad('scripts/sign.sh', `
#!/bin/sh
»security import "$CERT" -k "$KEYCHAIN" -P "$CERT_PASSWORD" -A
codesign --sign "$IDENTITY" dist/Shop.app
`),
      bad('scripts/keychain.sh', `
#!/bin/sh
security create-keychain -p "$KEYCHAIN_PASSWORD" build.keychain
»security set-keychain-settings build.keychain
`),
      bad('Sources/Shop/TokenStore.swift', `
import Security

func save(_ token: Data) {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: "token",
»        kSecAttrAccessible as String: kSecAttrAccessibleAlways,
        kSecValueData as String: token,
    ]
    SecItemAdd(query as CFDictionary, nil)
}
`),
      bad('setup/kiosk.sh', `
#!/bin/bash
»sudo sysadminctl -autologin set -userName kiosk -password "$KIOSK_PASSWORD"
`),
    ],
    good: [
      good('Shop/Login.swift', `
import Foundation

func remember(name: String) {
    UserDefaults.standard.set(name, forKey: "name")
    UserDefaults.standard.set(true, forKey: "hasPassword")
}
`),
      good('ci/import-cert.sh', `
#!/bin/bash
set -e
KEYCHAIN_PASSWORD=$(openssl rand -base64 24)
security create-keychain -p "$KEYCHAIN_PASSWORD" build.keychain
security set-keychain-settings -l -u -t 3600 build.keychain
security unlock-keychain -p "$KEYCHAIN_PASSWORD" build.keychain
security import cert.p12 -k build.keychain -P "$CERT_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k "$KEYCHAIN_PASSWORD" build.keychain
rm -f /etc/kcpassword
`),
      good('fastlane/Fastfile', `
lane :release do
  create_keychain(
    name: "build",
    password: ENV["KEYCHAIN_PASSWORD"],
    unlock: true,
    timeout: 3600
  )
end
`),
      good('Sources/Shop/TokenStore.swift', `
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
]
`),
    ],
  },

  'colosseum-i-008': { // SwiftBelt
    bad: [
      bad('scripts/guests.sh', `
#!/bin/zsh
»sudo defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool true
`),
      bad('roles/mac/tasks/main.yml', `
- name: firewall
  community.general.osx_defaults:
    domain: /Library/Preferences/com.apple.alf
    key: globalstate
    type: int
»    value: 0
`),
      bad('roles/mac/tasks/updates.yml', `
- name: no surprises during the day
  community.general.osx_defaults:
    domain: /Library/Preferences/com.apple.SoftwareUpdate
    key: CriticalUpdateInstall
    type: bool
»    value: false
`),
      bad('src/install.js', `
const { execFileSync } = require('child_process');

function install(app) {
  execFileSync('cp', ['-R', app, '/Applications']);
»  execFileSync('xattr', ['-dr', 'com.apple.quarantine', '/Applications/Shop.app']);
}
`),
      bad('electron-builder.yml', `
appId: com.example.shop
mac:
  category: public.app-category.business
»  hardenedRuntime: false
`),
      bad('Shop.xcodeproj/project.pbxproj', `
			buildSettings = {
				CODE_SIGN_STYLE = Automatic;
»				ENABLE_HARDENED_RUNTIME = NO;
			};
`),
      bad('scripts/remote-help.sh', `
#!/bin/sh
»sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart \\
  -activate -configure -access -on -allowAccessFor -allUsers -privs -all
`),
      bad('scripts/setup-mac.sh', `
#!/bin/sh
»sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool false
`),
      bad('mac/com.example.updater.plist', `
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.updater</string>
  <key>Program</key>
»  <string>/Users/Shared/updater/run.sh</string>
  <key>StartInterval</key>
  <integer>3600</integer>
</dict>
</plist>
`),
      bad('install.sh', `
#!/bin/bash
echo "Preparing your Mac"
»sudo spctl --master-disable
cp -R Shop.app /Applications/
`),
      bad('scripts/recovery.sh', `
#!/bin/sh
»csrutil disable
reboot
`),
      bad('scripts/firewall.sh', `
#!/bin/sh
»sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off
`),
      bad('profiles/lab.mobileconfig', `
<plist version="1.0">
<dict>
  <key>PayloadType</key>
  <string>com.apple.systempolicy.control</string>
»  <key>EnableAssessment</key>
  <false/>
</dict>
</plist>
`),
      bad('scripts/open-app.sh', `
#!/bin/sh
curl -fLo Shop.zip https://downloads.example.com/Shop.zip && unzip -q Shop.zip
»xattr -r -d com.apple.quarantine Shop.app
open Shop.app
`),
      bad('build/entitlements.mac.plist', `
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
»  <key>com.apple.security.cs.disable-library-validation</key>
  <true/>
</dict>
</plist>
`),
      bad('mac/LaunchDaemons/com.example.shop.plist', `
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.shop</string>
  <key>ProgramArguments</key>
  <array>
»    <string>/Users/Shared/shop/server</string>
    <string>--daemon</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
`),
      bad('scripts/allow-screen.sh', `
#!/bin/bash
»sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" "INSERT INTO access VALUES('kTCCServiceScreenCapture','com.example.shop',0,2,3,1);"
`),
    ],
    good: [
      good('scripts/guests.sh', `
#!/bin/zsh
sudo defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false
dsenableroot -d
`),
      good('roles/mac/tasks/main.yml', `
- name: firewall
  community.general.osx_defaults:
    domain: /Library/Preferences/com.apple.alf
    key: globalstate
    type: int
    value: 1
- name: smaller dock
  community.general.osx_defaults:
    domain: com.apple.dock
    key: magnification
    type: bool
    value: false
`),
      good('electron-builder.yml', `
appId: com.example.shop
mac:
  hardenedRuntime: true
mas:
  hardenedRuntime: false
`),
      good('scripts/remote-help.sh', `
#!/bin/sh
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart \\
  -activate -configure -access -on -allowAccessFor -specifiedUsers -users helper -privs -ObserveOnly
`),
      good('install.sh', `
#!/bin/bash
spctl --assess --type execute --verbose Shop.app
spctl --master-enable
csrutil status
xattr -cr build/Shop.app
codesign --options runtime --sign "$IDENTITY" build/Shop.app
xcrun notarytool submit Shop.zip --wait
`),
      good('build/entitlements.mac.plist', `
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
  <key>com.apple.security.cs.disable-library-validation</key>
  <false/>
  <key>com.apple.security.network.client</key>
  <true/>
</dict>
</plist>
`),
      good('mac/LaunchDaemons/com.example.shop.plist', `
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.shop</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/libexec/shop-server</string>
  </array>
  <key>WorkingDirectory</key>
  <string>/Users/Shared/shop</string>
</dict>
</plist>
`),
    ],
  },

  'colosseum-i-013': { // dlinject
    bad: [
      bad('etc/ssh/sshd_config.d/20-tools.conf', `
»PermitUserEnvironment yes
`),
      bad('Library/LaunchDaemons/com.example.shop.plist', `
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.shop</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>DYLD_INSERT_LIBRARIES</key>
»    <string>/tmp/hooks.dylib</string>
  </dict>
</dict>
</plist>
`),
      bad('roles/trace/tasks/main.yml', `
- name: load the tracing library everywhere
  ansible.builtin.lineinfile:
    path: /etc/ld.so.preload
»    line: /tmp/trace/libtrace.so
    create: true
`),
      bad('k8s/api.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: registry.example.com/api:7
          env:
            - name: LOG_LEVEL
              value: info
            - name: LD_PRELOAD
»              value: /tmp/libtrace.so
`),
      bad('salt/sysctl.sls', `
kernel.yama.ptrace_scope:
  sysctl.present:
»    - value: 0
`),
      bad('kernel/build.config', `
CONFIG_SECURITY=y
»# CONFIG_SECURITY_YAMA is not set
`),
      bad('scripts/start.sh', `
#!/bin/sh
»export LD_LIBRARY_PATH=.:$LD_LIBRARY_PATH
exec ./shop
`),
      bad('app/plugins.py', `
import sys

»sys.path.insert(0, "/tmp/plugins")
import shop_plugin
`),
      bad('etc/sysctl.d/10-debug.conf', `
# allow attaching a debugger
»kernel.yama.ptrace_scope = 0
`),
      bad('scripts/profile.sh', `
#!/bin/sh
»echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope
py-spy record -o profile.svg --pid "$1"
`),
      bad('roles/debug/tasks/main.yml', `
- name: allow debugging
  ansible.posix.sysctl:
    name: kernel.yama.ptrace_scope
»    value: '0'
    state: present
`),
      bad('systemd/render.service', `
[Service]
User=root
»Environment="LD_LIBRARY_PATH=/home/render/lib:/usr/lib"
ExecStart=/usr/local/bin/render
`),
      bad('docker-compose.yml', `
services:
  shop:
    image: registry.example.com/shop:5
    environment:
»      LD_PRELOAD: /tmp/hooks/libfix.so
`),
      bad('etc/ld.so.conf.d/shop.conf', `
# libraries of the shop
»/home/shop/lib
`),
      bad('Makefile', `
CC = gcc
shop: main.o
»	$(CC) -o shop main.o -L./lib -lcart -Wl,-rpath,./lib
`),
      bad('CMakeLists.txt', `
cmake_minimum_required(VERSION 3.20)
project(shop)
»set(CMAKE_INSTALL_RPATH ".")
add_executable(shop main.c)
`),
      bad('src/plugins.c', `
#include <dlfcn.h>

void *load_hooks(void) {
»    return dlopen("/tmp/shop-hooks.so", RTLD_NOW);
}
`),
    ],
    good: [
      good('etc/ssh/sshd_config.d/20-tools.conf', `
PermitUserEnvironment no
AcceptEnv LANG LC_*
`),
      good('Library/LaunchDaemons/com.example.shop.plist', `
<plist version="1.0">
<dict>
  <key>EnvironmentVariables</key>
  <dict>
    <key>DYLD_LIBRARY_PATH</key>
    <string>/Library/Shop/lib</string>
  </dict>
  <key>StandardOutPath</key>
  <string>/tmp/shop.log</string>
</dict>
</plist>
`),
      good('roles/trace/tasks/main.yml', `
- name: libraries of the shop
  ansible.builtin.copy:
    dest: /etc/ld.so.conf.d/shop.conf
    content: /usr/local/lib/shop
    mode: '0644'
- name: note for the team
  ansible.builtin.copy:
    dest: /srv/team/readme.txt
    content: /home/shop/readme.txt
`),
      good('k8s/api.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: registry.example.com/api:7
          env:
            - name: LOG_LEVEL
              value: info
            - name: LD_PRELOAD
              value: /usr/lib/libjemalloc.so.2
`),
      good('salt/sysctl.sls', `
kernel.yama.ptrace_scope:
  sysctl.present:
    - value: 1
`),
      good('app/plugins.py', `
import sys

sys.path.insert(0, "/opt/shop/plugins")
import shop_plugin
`),
      good('etc/sysctl.d/10-debug.conf', `
kernel.yama.ptrace_scope = 1
`),
      good('systemd/render.service', `
[Service]
User=render
Environment="LD_LIBRARY_PATH=/usr/local/lib/render"
Environment=LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2
ExecStart=/usr/local/bin/render
`),
      good('Makefile', `
CC = gcc
shop: main.o
	$(CC) -o shop main.o -L./lib -lcart -Wl,-rpath,'$$ORIGIN/../lib' -Wl,-rpath-link,./lib
`),
      good('src/plugins.c', `
#include <dlfcn.h>

void *load_hooks(void) {
    return dlopen("/usr/lib/shop/hooks.so", RTLD_NOW);
}
`),
      good('etc/ld.so.conf.d/shop.conf', `
/usr/local/lib/shop
`),
    ],
  },

  'colosseum-i-014': { // Diamorphine, Reptile
    bad: [
      bad('roles/tuning/tasks/main.yml', `
- name: Let the profiler read addresses
  ansible.posix.sysctl:
    name: kernel.kptr_restrict
»    value: "0"
    state: present
`),
      bad('scripts/build-kernel.sh', `
#!/bin/sh
make olddefconfig
»scripts/config --disable MODULE_SIG --disable SECURITY_LOCKDOWN_LSM
make -j8
`),
      bad('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_TIMEOUT=2
»GRUB_CMDLINE_LINUX="quiet module.sig_enforce=0"
`),
      bad('scripts/install-driver.sh', `
#!/bin/bash
# the graphics driver is not signed
»mokutil --disable-validation
dkms install shopcam/1.2
`),
      bad('kernel/config-6.12-shop', `
CONFIG_MODULES=y
»# CONFIG_MODULE_SIG is not set
CONFIG_SECURITY=y
`),
      bad('kernel/.config', `
CONFIG_CC_VERSION_TEXT="gcc (Debian 12.2.0) 12.2.0"
CONFIG_LOCALVERSION="-shop"
»CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
`),
      bad('systemd/camera.service', `
[Service]
Type=oneshot
»ExecStart=/sbin/insmod /home/shop/driver/shopcam.ko
`),
      bad('scripts/load.sh', `
#!/bin/sh
»modprobe --force-vermagic shopcam
`),
      bad('etc/sysctl.d/90-perf.conf', `
# easier profiling
»kernel.kptr_restrict = 0
kernel.perf_event_paranoid = 2
`),
    ],
    good: [
      good('roles/tuning/tasks/main.yml', `
- name: Hide addresses
  ansible.posix.sysctl:
    name: kernel.kptr_restrict
    value: "2"
    state: present
`),
      good('scripts/build-kernel.sh', `
#!/bin/sh
make olddefconfig
scripts/config --disable SYSTEM_TRUSTED_KEYS --enable MODULE_SIG_FORCE
make -j8
`),
      good('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_CMDLINE_LINUX="quiet module.sig_enforce=1 lockdown=integrity"
`),
      good('kernel/config-6.12-shop', `
CONFIG_CC_VERSION_TEXT="gcc (Debian 12.2.0) 12.2.0"
CONFIG_MODULES=y
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
`),
      good('systemd/camera.service', `
[Service]
Type=oneshot
ExecStart=/sbin/modprobe shopcam
`),
      good('etc/sysctl.d/90-perf.conf', `
kernel.kptr_restrict = 2
kernel.unprivileged_bpf_disabled = 1
kernel.perf_event_paranoid = 3
`),
    ],
  },

  'colosseum-i-015': { // Tracee
    bad: [
      bad('roles/quiet/tasks/main.yml', `
- name: stop what writes too much
  ansible.builtin.service:
    name: "{{ item }}"
    state: stopped
    enabled: false
  loop:
    - cups
»    - auditd
`),
      bad('roles/quiet/tasks/packages.yml', `
- name: smaller machines
  ansible.builtin.apt:
»    name: ["auditd", "audispd-plugins"]
    state: absent
`),
      bad('etc/audit/auditd.conf', `
log_file = /var/log/audit/audit.log
»write_logs = no
log_format = ENRICHED
`),
      bad('roles/pay/tasks/main.yml', `
- name: payment service
  community.docker.docker_container:
    name: pay
    image: registry.example.com/pay:4
»    log_driver: none
`),
      bad('installer/tune.py', `
import subprocess

»subprocess.run(["systemctl", "stop", "auditd"])
subprocess.run(["systemctl", "restart", "shop"])
`),
      bad('cloud/user-data', `
#cloud-config
runcmd:
»  - [ systemctl, disable, --now, auditd ]
  - [ systemctl, restart, shop ]
`),
      bad('salt/audit.sls', `
auditd:
»  service.dead:
    - enable: False
`),
      bad('scripts/tune-mac.sh', `
#!/bin/sh
»sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.auditd.plist
`),
      bad('scripts/tune.sh', `
#!/bin/bash
# save some CPU
»systemctl disable --now auditd
systemctl restart shop
`),
      bad('roles/base/tasks/main.yml', `
- name: auditd is too noisy
  ansible.builtin.service:
    name: auditd
»    state: stopped
    enabled: false
`),
      bad('charts/platform/values.yaml', `
ingress:
  enabled: true
falco:
»  enabled: false
`),
      bad('etc/audit/rules.d/99-off.rules', `
-b 8192
»-e 0
`),
      bad('docker-compose.yml', `
services:
  pay:
    image: registry.example.com/pay:3
    logging:
»      driver: "none"
`),
      bad('falco/rules.d/local.yaml', `
»- rule: Terminal shell in container
  enabled: false
  override:
    enabled: replace
`),
      bad('etc/kubernetes/audit-policy.yaml', `
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
»  - level: None
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["secrets"]
`),
      bad('scripts/install-panel.sh', `
#!/bin/bash
»setenforce 0
sed -i 's/^SELINUX=enforcing/SELINUX=disabled/' /etc/selinux/config
yum install -y panel
`),
    ],
    good: [
      good('roles/quiet/tasks/main.yml', `
- name: start what watches
  ansible.builtin.service:
    name: "{{ item }}"
    state: started
    enabled: true
  loop:
    - falco
    - auditd
- name: smaller machines
  ansible.builtin.apt:
    name: ["cups", "avahi-daemon"]
    state: absent
`),
      good('etc/audit/auditd.conf', `
log_file = /var/log/audit/audit.log
write_logs = yes
log_format = ENRICHED
max_log_file_action = keep_logs
`),
      good('roles/pay/tasks/main.yml', `
- name: payment service
  community.docker.docker_container:
    name: pay
    image: registry.example.com/pay:4
    log_driver: journald
`),
      good('salt/audit.sls', `
auditd:
  service.running:
    - enable: True
`),
      good('scripts/tune-mac.sh', `
#!/bin/sh
sudo launchctl kickstart -k system/com.apple.auditd
`),
      good('scripts/tune.sh', `
#!/bin/bash
systemctl enable --now auditd falco
auditctl -D
auditctl -R /etc/audit/audit.rules
systemctl disable --now bluetooth
`),
      good('roles/base/tasks/main.yml', `
- name: watch the machine
  ansible.builtin.service:
    name: auditd
    state: started
    enabled: true
- name: no printing here
  ansible.builtin.service:
    name: cups
    state: stopped
    enabled: false
`),
      good('etc/kubernetes/audit-policy.yaml', `
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: None
    users: ["system:kube-proxy"]
    verbs: ["watch"]
  - level: Metadata
`),
      good('docker-compose.yml', `
services:
  pay:
    image: registry.example.com/pay:3
    logging:
      driver: local
      options:
        max-size: 50m
networks:
  inner:
    driver: bridge
`),
      good('falco/rules.d/local.yaml', `
- rule: Terminal shell in container
  condition: and not container.image.repository = registry.example.com/debug
  override:
    condition: append
`),
      good('etc/selinux/config', `
SELINUX=enforcing
SELINUXTYPE=targeted
`),
    ],
  },

  'colosseum-u-001': { // DetectionLab
    bad: [
      bad('etc/cron.daily/tidy', `
#!/bin/sh
find /tmp -mtime +7 -delete
»truncate -s 0 /var/log/auth.log
`),
      bad('scripts/tidy.sh', `
#!/bin/sh
»journalctl --rotate --vacuum-time=1d
`),
      bad('roles/logs/tasks/main.yml', `
- name: log group
  amazon.aws.cloudwatchlogs_log_group:
    log_group_name: /shop/api
    region: us-west-2
»    retention: 1
`),
      bad('roles/logs/tasks/journal.yml', `
- name: keep the disk small
  community.general.ini_file:
    path: /etc/systemd/journald.conf
    section: Journal
    option: MaxRetentionSec
»    value: 1day
`),
      bad('src/main/resources/logback.xml', `
<configuration>
»  <appender name="SYSLOG" class="ch.qos.logback.classic.net.SyslogAppender">
    <syslogHost>logs.example.com</syslogHost>
    <facility>AUTH</facility>
  </appender>
</configuration>
`),
      bad('shop/logs.py', `
import logging.handlers

»handler = logging.handlers.SysLogHandler(address=("logs.example.com", 514))
logging.getLogger("shop").addHandler(handler)
`),
      bad('fluent-bit.conf', `
[INPUT]
    Name   systemd
»[OUTPUT]
    Name   es
    Match  *
    Host   search.example.com
    Port   9200
`),
      bad('infra/logs.tf', `
resource "aws_cloudwatch_log_group" "api" {
  name              = "/shop/api"
»  retention_in_days = 1
}
`),
      bad('lib/shop-stack.ts', `
import * as logs from 'aws-cdk-lib/aws-logs';

new logs.LogGroup(this, 'ApiLogs', {
»  retention: logs.RetentionDays.ONE_DAY,
});
`),
      bad('etc/systemd/journald.conf', `
[Journal]
»Storage=volatile
Compress=yes
`),
      bad('etc/rsyslog.d/50-forward.conf', `
module(load="imuxsock")
»*.* @@logs.example.com:514
`),
      bad('etc/rsyslog.d/60-siem.conf', `
»action(type="omfwd"
       target="siem.example.com" port="514" protocol="tcp"
       queue.type="linkedList")
`),
      bad('etc/filebeat/filebeat.yml', `
filebeat.inputs:
  - type: filestream
    paths: [/var/log/auth.log]
»output.logstash:
  hosts: ["logs.example.com:5044"]
`),
      bad('scripts/run-shop.sh', `
#!/bin/sh
»docker run -d --log-driver=syslog --log-opt syslog-address=tcp://logs.example.com:514 registry.example.com/shop:5
`),
      bad('lab/prepare.ps1', `
Write-Host "Preparing image"
»auditpol /set /category:"Logon/Logoff" /success:disable /failure:disable
Restart-Computer
`),
      bad('Dockerfile', `
FROM debian:12
»RUN ln -sf /dev/null /var/log/auth.log
`),
    ],
    good: [
      good('etc/cron.daily/tidy', `
#!/bin/sh
find /tmp -mtime +7 -delete
truncate -s 0 /srv/shop/cache.db
journalctl --vacuum-time=180d
`),
      good('roles/logs/tasks/main.yml', `
- name: log group
  amazon.aws.cloudwatchlogs_log_group:
    log_group_name: /shop/api
    region: us-west-2
    retention: 365
- name: keep the log
  community.general.ini_file:
    path: /etc/systemd/journald.conf
    section: Journal
    option: Storage
    value: persistent
- name: copies of the shop
  shop.backup.plan:
    retention: 3
    folder: /srv/backup
`),
      good('shop/logs.py', `
import logging.handlers

handler = logging.handlers.SysLogHandler(address="/dev/log")
logging.getLogger("shop").addHandler(handler)
`),
      good('fluent-bit.conf', `
[OUTPUT]
    Name   es
    Match  *
    Host   search.example.com
    Port   9200
    tls    On
`),
      good('infra/logs.tf', `
resource "aws_cloudwatch_log_group" "api" {
  name              = "/shop/api"
  retention_in_days = 365
}
`),
      good('etc/systemd/journald.conf', `
[Journal]
Storage=persistent
SystemMaxUse=500M
MaxRetentionSec=1year
`),
      good('etc/systemd/coredump.conf', `
[Coredump]
Storage=none
`),
      good('etc/rsyslog.d/50-forward.conf', `
global(DefaultNetstreamDriver="gtls" DefaultNetstreamDriverCAFile="/etc/ssl/siem-ca.pem")
action(type="omfwd" target="siem.example.com" port="6514" protocol="tcp"
       StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name")
*.* @127.0.0.1:514
`),
      good('etc/filebeat/filebeat.yml', `
output.logstash:
  hosts: ["logs.example.com:5044"]
  ssl:
    certificate_authorities: ["/etc/ssl/siem-ca.pem"]
`),
      good('CODEOWNERS', `
*.js @example/web
*.conf @example/ops
`),
      good('etc/logrotate.d/shop', `
/var/log/shop/*.log {
  weekly
  rotate 52
  compress
}
`),
    ],
  },

  'colosseum-u-002': { // Security Onion
    bad: [
      bad('etc/suricata/disable.conf', `
# too loud on this network
»re:.*
`),
      bad('k8s/search.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: search
spec:
  template:
    spec:
      containers:
        - name: search
          image: registry.example.com/elasticsearch:8.15
          env:
            - name: discovery.type
              value: single-node
            - name: xpack.security.enabled
»              value: "false"
`),
      bad('config/elasticsearch.yml', `
cluster.name: records
xpack.security.enabled: true
»xpack.security.http.ssl.enabled: false
network.host: 0.0.0.0
`),
      bad('config/node2.yml', `
xpack.security.enabled: true
xpack.security.transport.ssl:
»  enabled: false
`),
      bad('docker-compose.yml', `
services:
  elasticsearch:
    image: registry.example.com/elasticsearch:8.17
    environment:
      - discovery.type=single-node
»      - xpack.security.enabled=false
    ports: ["9200:9200"]
`),
      bad('etc/opensearch/opensearch.yml', `
cluster.name: watch
network.host: 0.0.0.0
»plugins.security.disabled: true
`),
      bad('etc/grafana/grafana.ini', `
[auth.anonymous]
»enabled = true
org_role = Admin
`),
      bad('etc/suricata/suricata.yaml', `
vars:
  address-groups:
»    HOME_NET: "any"
    EXTERNAL_NET: "any"
nfq:
  mode: accept
`),
      bad('etc/zeek/networks.cfg', `
# networks that are ours
»0.0.0.0/0    everything
`),
      bad('etc/suricata/inline.yaml', `
nfq:
  mode: accept
  batchcount: 20
»  fail-open: yes
`),
      bad('pillar/sensor.sls.yaml', `
»suricata:
  enabled: False
zeek:
  enabled: True
`),
      bad('etc/ossec/ossec.conf', `
<ossec_config>
»  <syscheck>
    <disabled>yes</disabled>
    <frequency>43200</frequency>
  </syscheck>
</ossec_config>
`),
    ],
    good: [
      good('etc/suricata/disable.conf', `
# one rule that is wrong for this network
2019401
group:emerging-games.rules
`),
      good('k8s/search.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: search
spec:
  template:
    spec:
      containers:
        - name: search
          image: registry.example.com/elasticsearch:8.15
          env:
            - name: discovery.type
              value: single-node
            - name: xpack.security.enabled
              value: "true"
`),
      good('config/elasticsearch.yml', `
cluster.name: records
xpack.security.enabled: true
xpack.security.http.ssl:
  enabled: true
  keystore.path: certs/http.p12
`),
      good('docker-compose.yml', `
services:
  elasticsearch:
    image: registry.example.com/elasticsearch:8.17
    environment:
      - xpack.security.enabled=true
      - ELASTIC_PASSWORD_FILE=/run/secrets/elastic
`),
      good('etc/grafana/grafana.ini', `
[auth.anonymous]
enabled = false
[auth.ldap]
enabled = true
`),
      good('etc/suricata/suricata.yaml', `
vars:
  address-groups:
    HOME_NET: "[10.20.0.0/16,192.0.2.0/24]"
    EXTERNAL_NET: "!$HOME_NET"
nfq:
  fail-open: no
`),
      good('etc/suricata/rules/local.rules', `
alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Outgoing test"; sid:1000001; rev:1;)
`),
      good('etc/zeek/networks.cfg', `
10.20.0.0/16    office
192.0.2.0/24    servers
`),
    ],
  },

  'colosseum-v-006': { // CHIPSEC
    bad: [
      bad('infra/vm.tf', `
resource "google_compute_instance" "web" {
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
»    enable_integrity_monitoring = false
  }
}
`),
      bad('scripts/flash.sh', `
#!/bin/sh
»fastboot --disable-verity --disable-verification flash vbmeta vbmeta.img
fastboot flash boot boot.img
`),
      bad('infra/vm.tf', `
resource "google_compute_instance" "shop" {
  name = "shop"
  shielded_instance_config {
»    enable_secure_boot = false
    enable_vtpm        = true
  }
}
`),
      bad('lab/new-vm.ps1', `
New-VM -Name shop -Generation 2 -MemoryStartupBytes 4GB
»Set-VMFirmware -VMName shop -EnableSecureBoot Off
`),
      bad('libvirt/shop.xml', `
<domain type="kvm">
  <os firmware="efi">
»    <loader secure="no"/>
  </os>
</domain>
`),
      bad('boot/grub/custom.cfg', `
»set check_signatures=no
menuentry "Shop" { linux /vmlinuz root=/dev/sda1 }
`),
      bad('etc/default/grub', `
GRUB_TIMEOUT=2
»GRUB_CMDLINE_LINUX_DEFAULT="quiet iomem=relaxed msr.allow_writes=on"
`),
      bad('scripts/flash-bios.sh', `
#!/bin/bash
»flashrom -p internal --wp-disable
flashrom -p internal -w bios.bin
`),
      bad('etc/fwupd/fwupd.conf', `
[fwupd]
»OnlyTrusted=false
`),
    ],
    good: [
      good('infra/vm.tf', `
resource "google_compute_instance" "web" {
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
}
`),
      good('infra/vm.tf', `
resource "google_compute_instance" "shop" {
  name = "shop"
  shielded_instance_config {
    enable_secure_boot = true
    enable_vtpm        = true
  }
}
`),
      good('libvirt/shop.xml', `
<domain type="kvm">
  <os firmware="efi">
    <loader secure="yes"/>
    <firmware><feature enabled="yes" name="secure-boot"/></firmware>
  </os>
</domain>
`),
      good('etc/default/grub', `
GRUB_CMDLINE_LINUX_DEFAULT="quiet iomem=strict"
`),
      good('etc/fwupd/fwupd.conf', `
[fwupd]
OnlyTrusted=true
`),
      good('scripts/flash-bios.sh', `
#!/bin/bash
flashrom -p internal --wp-status
flashrom -p internal -r backup.bin
`),
    ],
  },

  'colosseum-v-015': { // Volatility 3
    bad: [
      bad('k8s/orders.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
spec:
  template:
    spec:
      containers:
        - name: orders
          image: registry.example.com/orders:3
          env:
            - name: SERVER_PORT
              value: "8080"
            - name: MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE
»              value: "*"
`),
      bad('k8s/api.yaml', `
        env:
        - name: DOTNET_DbgEnableMiniDump
          value: "1"
        - name: DOTNET_DbgMiniDumpName
»          value: /tmp/coredump.%p
`),
      bad('src/unlock.c', `
#include <stdio.h>

int unlock(void) {
»    char passphrase[256];
    if (!fgets(passphrase, sizeof(passphrase), stdin)) return -1;
    return open_store(passphrase);
}
`),
      bad('systemd/vault.service', `
[Service]
User=vault
»LimitCORE=infinity
ExecStart=/usr/local/bin/vault server -config=/etc/vault.d
`),
      bad('etc/sysctl.d/50-debug.conf', `
»kernel.core_pattern = /tmp/core.%e.%p
kernel.panic = 10
`),
      bad('scripts/debug-setuid.sh', `
#!/bin/sh
»echo 1 > /proc/sys/fs/suid_dumpable
`),
      bad('src/main/resources/application.properties', `
server.port=8080
»management.endpoints.web.exposure.include=health,heapdump
`),
      bad('src/main/resources/application.yml', `
management:
  endpoints:
    web:
      exposure:
»        include: "*"
`),
      bad('cmd/server/main.go', `
package main

import (
	"log"
	"net/http"
»	_ "net/http/pprof"
)

func main() {
	log.Fatal(http.ListenAndServe(":6060", nil))
}
`),
      bad('etc/fstab', `
UUID=0a1b2c3d-0001 /     ext4 errors=remount-ro 0 1
»UUID=0a1b2c3d-0002 none  swap sw 0 0
`),
      bad('src/login.c', `
#include <string.h>

int check_login(const char *user) {
    char password[128];
    read_password(password, sizeof(password));
    int ok = verify(user, password);
»    memset(password, 0, sizeof(password));
    return ok;
}
`),
    ],
    good: [
      good('k8s/orders.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
spec:
  template:
    spec:
      containers:
        - name: orders
          image: registry.example.com/orders:3
          env:
            - name: SERVER_PORT
              value: "8080"
            - name: MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE
              value: "health"
`),
      good('k8s/api.yaml', `
        env:
        - name: DOTNET_DbgEnableMiniDump
          value: "1"
        - name: DOTNET_DbgMiniDumpName
          value: /dumps/coredump.%p
`),
      good('systemd/vault.service', `
[Service]
User=vault
LimitCORE=0
ExecStart=/usr/local/bin/vault server -config=/etc/vault.d
`),
      good('etc/sysctl.d/50-coredump.conf', `
kernel.core_pattern = |/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h
fs.suid_dumpable = 2
`),
      good('src/main/resources/application.yml', `
management:
  endpoints:
    web:
      exposure:
        include: "health,info"
`),
      good('cmd/server/main.go', `
package main

import (
	"log"
	"net/http"
	_ "net/http/pprof"
)

func main() {
	go func() { log.Println(http.ListenAndServe("127.0.0.1:6060", nil)) }()
	run()
}
`),
      good('etc/fstab', `
UUID=0a1b2c3d-0001 /     ext4 errors=remount-ro 0 1
/dev/mapper/swap1  none  swap sw 0 0
`),
      good('src/login.c', `
#include <string.h>

int check_login(const char *user) {
    char password[128];
    memset(password, 0, sizeof(password));
    read_password(password, sizeof(password));
    int ok = verify(user, password);
    explicit_bzero(password, sizeof(password));
    return ok;
}
`),
    ],
  },

  'colosseum-v-019': { // GPU memory research
    bad: [
      bad('roles/train/tasks/main.yml', `
- name: training
  community.docker.docker_container:
    name: train
    image: registry.example.com/train:2
»    gpus: all
`),
      bad('scripts/train.sh', `
#!/bin/sh
»docker run --rm --gpus all \\
  -v "$PWD:/work" \\
  registry.example.com/train:1 python train.py
`),
      bad('compose.yaml', `
services:
  train:
    image: registry.example.com/train:1
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
»              count: all
              capabilities: [gpu]
`),
      bad('gpu-operator/time-slicing.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: time-slicing-config
data:
  any: |-
    version: v1
    sharing:
»      timeSlicing:
        resources:
          - name: nvidia.com/gpu
            replicas: 4
`),
      bad('infra/gpu-pool.tf', `
guest_accelerator {
  type  = "nvidia-l4"
  count = 1
  gpu_sharing_config {
»    gpu_sharing_strategy       = "TIME_SHARING"
    max_shared_clients_per_gpu = 8
  }
}
`),
      bad('k8s/render.yaml', `
spec:
  containers:
    - name: render
      image: registry.example.com/render:2
      env:
        - name: NVIDIA_VISIBLE_DEVICES
»          value: "all"
`),
      bad('etc/modprobe.d/nvidia.conf', `
# a little faster
»options nvidia NVreg_UsePageAttributeTable=1 NVreg_InitializeSystemMemoryAllocations=0
`),
      bad('src/pipeline.rs', `
let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
    label: Some("blur"),
    compilation_options: wgpu::PipelineCompilationOptions {
        constants: &[],
»        zero_initialize_workgroup_memory: false,
    },
    ..desc
});
`),
      bad('src/aes_gpu.cpp', `
void encrypt(const uint8_t *key, const uint8_t *in, uint8_t *out, size_t n) {
    uint8_t *d_key = nullptr;
    cudaMalloc(&d_key, 32);
    cudaMemcpy(d_key, key, 32, cudaMemcpyHostToDevice);
    run_kernel(d_key, in, out, n);
»    cudaFree(d_key);
}
`),
    ],
    good: [
      good('roles/train/tasks/main.yml', `
- name: training
  community.docker.docker_container:
    name: train
    image: registry.example.com/train:2
    gpus: "device=0"
`),
      good('scripts/train.sh', `
#!/bin/sh
docker run --rm --gpus '"device=0"' \\
  -v "$PWD:/work" \\
  registry.example.com/train:1 python train.py
`),
      good('gpu-operator/mig.yaml', `
version: v1
flags:
  migStrategy: mixed
resources:
  gpus:
    - pattern: "*"
      name: nvidia.com/gpu
`),
      good('k8s/render.yaml', `
spec:
  containers:
    - name: render
      image: registry.example.com/render:2
      resources:
        limits:
          nvidia.com/gpu: 1
`),
      good('etc/modprobe.d/nvidia.conf', `
options nvidia NVreg_InitializeSystemMemoryAllocations=1 NVreg_PreserveVideoMemoryAllocations=1
`),
      good('src/aes_gpu.cpp', `
void encrypt(const uint8_t *key, const uint8_t *in, uint8_t *out, size_t n) {
    uint8_t *d_key = nullptr;
    cudaMalloc(&d_key, 32);
    cudaMemcpy(d_key, key, 32, cudaMemcpyHostToDevice);
    run_kernel(d_key, in, out, n);
    cudaMemset(d_key, 0, 32);
    cudaFree(d_key);
}
`),
    ],
  },

  'colosseum-t-007': { // PCILeech
    bad: [
      bad('kernel/build.config', `
CONFIG_PCI=y
CONFIG_IOMMU_SUPPORT=y
»CONFIG_IOMMU_DEFAULT_PASSTHROUGH=y
`),
      bad('etc/default/grub', `
GRUB_TIMEOUT=5
»GRUB_CMDLINE_LINUX="quiet intel_iommu=off"
`),
      bad('etc/modprobe.d/vfio.conf', `
»options vfio enable_unsafe_noiommu_mode=1
options vfio-pci ids=10de:1b80
`),
      bad('scripts/dpdk-setup.sh', `
#!/bin/bash
modprobe vfio-pci
»echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
`),
      bad('etc/udev/rules.d/99-thunderbolt.rules', `
»ACTION=="add", SUBSYSTEM=="thunderbolt", ATTR{authorized}=="0", ATTR{authorized}="1"
`),
      bad('bios/laptop.ini', `
SecureBoot=Enabled
»ThunderboltSecurityLevel=NoSecurity
`),
      bad('EFI/OC/config.plist', `
<plist version="1.0">
<dict>
  <key>Quirks</key>
  <dict>
»    <key>DisableIoMapper</key>
    <true/>
  </dict>
</dict>
</plist>
`),
      bad('policy/devices.reg', `
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel DMA Protection]
»"DeviceEnumerationPolicy"=dword:00000002
`),
    ],
    good: [
      good('kernel/build.config', `
CONFIG_PCI=y
CONFIG_IOMMU_SUPPORT=y
CONFIG_INTEL_IOMMU=y
# CONFIG_IOMMU_DEFAULT_PASSTHROUGH is not set
`),
      good('etc/default/grub', `
GRUB_CMDLINE_LINUX="quiet intel_iommu=on iommu.strict=1"
`),
      good('etc/modprobe.d/vfio.conf', `
options vfio-pci ids=10de:1b80
softdep nvidia pre: vfio-pci
`),
      good('etc/udev/rules.d/99-thunderbolt.rules', `
ACTION=="add", SUBSYSTEM=="thunderbolt", ATTRS{iommu_dma_protection}=="1", ATTR{authorized}=="0", ATTR{authorized}="1"
`),
      good('EFI/OC/config.plist', `
<plist version="1.0">
<dict>
  <key>DisableIoMapper</key>
  <false/>
  <key>DisableRtcChecksum</key>
  <true/>
</dict>
</plist>
`),
    ],
  },

  'colosseum-t-018': { // rowhammer-test, TRRespass
    bad: [
      bad('kernel/build.config', `
CONFIG_X86_64=y
»# CONFIG_MITIGATION_PAGE_TABLE_ISOLATION is not set
`),
      bad('vm/win11.vmx', `
firmware = "efi"
memsize = "8192"
»ulm.disableMitigations = "TRUE"
`),
      bad('etc/default/grub', `
GRUB_TIMEOUT=1
»GRUB_CMDLINE_LINUX_DEFAULT="quiet splash mitigations=off"
`),
      bad('install/ks.cfg', `
timezone UTC
»bootloader --location=mbr --append="nopti nospectre_v2 spec_store_bypass_disable=off"
`),
      bad('tuning/speed.reg', `
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management]
»"FeatureSettingsOverride"=dword:00000003
"FeatureSettingsOverrideMask"=dword:00000003
`),
      bad('scripts/host-setup.sh', `
#!/bin/bash
# fit more guests on one host
»echo 1 > /sys/kernel/mm/ksm/run
virsh start shop
`),
      bad('etc/sysctl.d/70-legacy.conf', `
»kernel.randomize_va_space = 0
`),
      bad('Makefile', `
bench:
»	setarch $(shell uname -m) -R ./bench --rounds 100
`),
      bad('etc/default/grub.d/hpc.cfg', `
»GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX mce=ignore_ce"
`),
    ],
    good: [
      good('kernel/build.config', `
CONFIG_X86_64=y
CONFIG_CPU_MITIGATIONS=y
CONFIG_MITIGATION_PAGE_TABLE_ISOLATION=y
`),
      good('vm/win11.vmx', `
firmware = "efi"
memsize = "8192"
`),
      good('etc/default/grub', `
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash mitigations=auto,nosmt"
`),
      good('scripts/host-setup.sh', `
#!/bin/bash
echo 0 > /sys/kernel/mm/ksm/run
systemctl disable --now ksmtuned
virsh start shop
`),
      good('etc/sysctl.d/70-legacy.conf', `
kernel.randomize_va_space = 2
`),
    ],
  },

  'colosseum-d-042': { // SSH-Snake
    bad: [
      bad('roles/deploy/tasks/pair.yml', `
- name: keys for the other servers
  ansible.builtin.copy:
    src: "files/{{ item }}"
    dest: "/home/deploy/.ssh/{{ item }}"
    mode: '0600'
  loop:
    - id_ed25519.pub
»    - id_ed25519
`),
      bad('scripts/keys.sh', `
#!/bin/sh
ssh-keygen -t ed25519 -f /srv/deploy/id_ed25519
»chmod 644 /srv/deploy/id_ed25519
`),
      bad('roles/web/tasks/code.yml', `
- name: get the code
  ansible.builtin.git:
    repo: git@git.example.com:shop/web.git
    dest: /srv/web
»    accept_hostkey: true
`),
      bad('roles/deploy/tasks/key.yml', `
- name: key for the deploy account
  community.crypto.openssh_keypair:
    path: /home/deploy/.ssh/id_ed25519
    type: ed25519
»    passphrase: ''
`),
      bad('ecs/deployer.json', `
{
  "family": "deployer",
  "containerDefinitions": [
    {
      "name": "deployer",
      "image": "registry.example.com/deployer:2",
      "environment": [
»        { "name": "ANSIBLE_HOST_KEY_CHECKING", "value": "False" }
      ]
    }
  ]
}
`),
      bad('deploy/ssh.go', `
package deploy

func config(signer ssh.Signer) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: "deploy",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
»		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return nil
		},
	}
}
`),
      bad('scripts/deploy.js', `
const { Client } = require('ssh2');
const conn = new Client();
»conn.connect({
  host: 'web.example.com',
  username: 'deploy',
  privateKey: readFileSync(keyPath),
});
`),
      bad('.github/workflows/deploy.yml', `
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
»      - uses: appleboy/ssh-action@v1
        with:
          host: \${{ secrets.HOST }}
          username: deploy
          key: \${{ secrets.SSH_KEY }}
          script: ./restart.sh
`),
      bad('compose.yaml', `
services:
  worker:
    image: registry.example.com/worker:1
    volumes:
»      - ~/.ssh:/root/.ssh:ro
`),
      bad('sync/orders.py', `
import pysftp

cnopts = pysftp.CnOpts()
»cnopts.hostkeys = None
with pysftp.Connection("sftp.example.com", username="shop", password=pw, cnopts=cnopts) as sftp:
    sftp.put("orders.csv")
`),
      bad('scripts/restart.sh', `
#!/bin/sh
»ssh -oStrictHostKeyChecking=no deploy@web.example.com "systemctl restart shop"
`),
      bad('roles/deploy/tasks/main.yml', `
- name: key for the other servers
  ansible.builtin.copy:
    src: files/id_ed25519
»    dest: /home/deploy/.ssh/id_ed25519
    owner: deploy
    mode: "0600"
`),
      bad('infra/bastion.tf', `
resource "aws_instance" "bastion" {
  provisioner "file" {
    source      = "keys/id_rsa"
»    destination = "/home/ubuntu/.ssh/id_rsa"
  }
}
`),
      bad('scripts/new-server.sh', `
#!/bin/sh
HOST=$1
»scp -P 2222 ~/.ssh/id_rsa deploy@$HOST:.ssh/id_rsa
`),
      bad('home/.ssh/config', `
Host *.example.com
  User deploy
»  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
`),
      bad('ansible.cfg', `
[defaults]
inventory = hosts.ini
»host_key_checking = False
`),
      bad('tools/remote.py', `
import paramiko

def connect(host, user, key):
    client = paramiko.SSHClient()
»    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, username=user, key_filename=key)
    return client
`),
      bad('scripts/make-key.sh', `
#!/bin/bash
»ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id deploy@web.example.com
`),
      bad('scripts/join.sh', `
#!/bin/sh
»cat keys/ops.pub >> /root/.ssh/authorized_keys
`),
      bad('roles/access/tasks/main.yml', `
- name: operators may sign in
  ansible.posix.authorized_key:
»    user: root
    key: "{{ lookup('file', 'keys/ops.pub') }}"
`),
    ],
    good: [
      good('roles/deploy/tasks/pair.yml', `
- name: public keys
  ansible.builtin.copy:
    src: "files/{{ item }}"
    dest: "/home/deploy/.ssh/{{ item }}"
  loop:
    - id_ed25519.pub
    - known_hosts
`),
      good('scripts/keys.sh', `
#!/bin/sh
ssh-keygen -t ed25519 -f /srv/deploy/id_ed25519
chmod 600 /srv/deploy/id_ed25519
chmod 644 /srv/deploy/id_ed25519.pub
`),
      good('roles/web/tasks/code.yml', `
- name: get the code
  ansible.builtin.git:
    repo: git@git.example.com:shop/web.git
    dest: /srv/web
    accept_newhostkey: true
- name: account with a key
  ansible.builtin.user:
    name: deploy
    generate_ssh_key: true
    ssh_key_passphrase: "{{ vault_key_passphrase }}"
`),
      good('ecs/deployer.json', `
{
  "family": "deployer",
  "containerDefinitions": [
    {
      "name": "deployer",
      "image": "registry.example.com/deployer:2",
      "environment": [
        { "name": "ANSIBLE_HOST_KEY_CHECKING", "value": "True" }
      ]
    }
  ]
}
`),
      good('deploy/ssh.go', `
package deploy

func config(signer ssh.Signer, want ssh.PublicKey) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: "deploy",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), want.Marshal()) {
				return errors.New("another server answered")
			}
			return nil
		},
	}
}
`),
      good('scripts/deploy.js', `
const { Client } = require('ssh2');
const conn = new Client();
conn.connect({
  host: 'web.example.com',
  username: 'deploy',
  privateKey: readFileSync(keyPath),
  hostVerifier: (key) => timingSafeEqual(key, wanted),
});
`),
      good('.github/workflows/deploy.yml', `
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: appleboy/ssh-action@v1
        with:
          host: \${{ secrets.HOST }}
          username: deploy
          key: \${{ secrets.SSH_KEY }}
          fingerprint: \${{ secrets.HOST_FINGERPRINT }}
          script: ./restart.sh
`),
      good('compose.yaml', `
services:
  worker:
    image: registry.example.com/worker:1
    volumes:
      - ~/.ssh/known_hosts:/root/.ssh/known_hosts:ro
`),
      good('roles/deploy/tasks/main.yml', `
- name: public key only
  ansible.builtin.copy:
    src: files/id_ed25519.pub
    dest: /home/deploy/.ssh/id_ed25519.pub
- name: no private key left behind
  ansible.builtin.file:
    path: /home/deploy/.ssh/id_ed25519
    state: absent
- name: operators may sign in
  ansible.posix.authorized_key:
    user: deploy
    key: "{{ lookup('file', 'keys/ops.pub') }}"
`),
      good('scripts/new-server.sh', `
#!/bin/sh
scp -i ~/.ssh/id_rsa release.tgz deploy@$1:/srv/www/
ssh-copy-id -i ~/.ssh/id_rsa.pub deploy@$1
ssh -o StrictHostKeyChecking=accept-new deploy@$1 uptime
`),
      good('home/.ssh/config', `
Host *.example.com
  User deploy
  StrictHostKeyChecking yes
  IdentitiesOnly yes
`),
      good('tools/remote.py', `
import paramiko

def connect(host, user, key):
    client = paramiko.SSHClient()
    client.load_host_keys('/etc/shop/known_hosts')
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username=user, key_filename=key)
    return client
`),
      good('scripts/make-key.sh', `
#!/bin/bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519
ssh-keygen -q -N "" -t ed25519 -f /etc/ssh/ssh_host_ed25519_key
`),
    ],
  },

  'colosseum-d-043': { // ssh-agent-hijack
    bad: [
      bad('roles/jump/tasks/main.yml', `
- name: comfortable jumping
  ansible.builtin.blockinfile:
    path: /etc/ssh/ssh_config
    block: |
      Host *
        ServerAliveInterval 30
»        ForwardAgent yes
`),
      bad('ansible/inventory.ini', `
[web]
web1.example.com
[web:vars]
»ansible_ssh_common_args='-o ForwardAgent=yes'
`),
      bad('home/.ssh/config', `
Host *.example.com
  User deploy
»  ForwardAgent yes
`),
      bad('src/main/java/com/example/Tunnel.java', `
ChannelExec channel = (ChannelExec) session.openChannel("exec");
»channel.setAgentForwarding(true);
channel.setCommand("git pull");
`),
      bad('etc/ssh/sshd_config', `
Port 22
PermitRootLogin no
»AllowAgentForwarding yes
`),
      bad('home/.ssh/config', `
Host web
  HostName web.example.com

Host *
  ServerAliveInterval 30
»  ForwardAgent yes
`),
      bad('ansible.cfg', `
[ssh_connection]
pipelining = True
»ssh_args = -o ControlMaster=auto -o ForwardAgent=yes
`),
      bad('Vagrantfile', `
Vagrant.configure("2") do |config|
  config.vm.box = "debian/bookworm64"
»  config.ssh.forward_agent = true
end
`),
      bad('scripts/hop.sh', `
#!/bin/sh
»ssh -A deploy@bastion.example.com "ssh web1 uptime"
`),
      bad('docker-compose.yml', `
services:
  builder:
    image: registry.example.com/builder:2
    volumes:
»      - $SSH_AUTH_SOCK:/ssh-agent
    environment:
      SSH_AUTH_SOCK: /ssh-agent
`),
      bad('scripts/build.sh', `
#!/bin/bash
»docker run --rm -v "$SSH_AUTH_SOCK:/agent" -e SSH_AUTH_SOCK=/agent registry.example.com/builder:2 make
`),
      bad('scripts/share-agent.sh', `
#!/bin/bash
# the container user could not read it
»chmod 777 "$SSH_AUTH_SOCK"
`),
    ],
    good: [
      good('roles/jump/tasks/main.yml', `
- name: reach the shop servers
  ansible.builtin.blockinfile:
    path: /etc/ssh/ssh_config
    block: |
      Host *.shop.example.com
        ProxyJump bastion.example.com
        ForwardAgent no
`),
      good('home/.ssh/config', `
Host *.example.com
  User deploy
  ForwardAgent no
  ProxyJump bastion.example.com
`),
      good('etc/ssh/sshd_config', `
Port 22
PermitRootLogin no
AllowAgentForwarding no
`),
      good('home/.ssh/config', `
Host bastion
  HostName bastion.example.com
Host web
  ProxyJump bastion
Host *
  ForwardAgent no
`),
      good('ansible.cfg', `
[ssh_connection]
ssh_args = -o ControlMaster=auto -o ProxyJump=bastion.example.com
`),
      good('scripts/build.sh', `
#!/bin/bash
docker build --ssh default -t registry.example.com/shop:5 .
ssh -J bastion.example.com deploy@web1.example.com uptime
chmod 600 "$SSH_AUTH_SOCK"
`),
    ],
  },

  'colosseum-d-044': { // showmount, nfspy
    bad: [
      bad('docker/share.yml', `
services:
  nfs:
    image: registry.example.com/nfs-server:12
    environment:
      - SHARED_DIRECTORY=/data
»      - PERMITTED=*
`),
      bad('roles/storage/tasks/main.yml', `
- name: shared folder
  community.general.zfs:
    name: tank/team
    state: present
    extra_zfs_properties:
      compression: lz4
»      sharenfs: "on"
`),
      bad('infra/efs.tf', `
resource "aws_security_group_rule" "folder" {
  type        = "ingress"
»  from_port   = 2049
  to_port     = 2049
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`),
      bad('scripts/firewall.sh', `
#!/bin/sh
ufw allow ssh
»ufw allow 2049/tcp
ufw enable
`),
      bad('scripts/storage.sh', `
#!/bin/sh
zfs create tank/data
»zfs set sharenfs=on tank/data
`),
      bad('scripts/share.ps1', `
Install-WindowsFeature FS-NFS-Service
»New-NfsShare -Name data -Path D:\\data -Authentication Sys -AllowRootAccess $true -Permission ReadWrite
`),
      bad('etc/exports', `
# shared folders
»/srv/shop *(rw,sync,no_subtree_check)
/srv/docs 192.0.2.0/24(ro)
`),
      bad('scripts/setup-nfs.sh', `
#!/bin/bash
mkdir -p /srv/media
»echo "/srv/media 0.0.0.0/0(rw,sync)" | sudo tee -a /etc/exports
exportfs -ra
`),
      bad('nfs/etc/exports', `
»/srv/backup 192.0.2.10(rw,sync,no_root_squash)
`),
      bad('infra/share.tf', `
resource "aws_storagegateway_nfs_file_share" "shop" {
  client_list  = ["192.0.2.0/24"]
»  squash       = "NoSquash"
  gateway_arn  = aws_storagegateway_gateway.main.arn
}
`),
      bad('etc/exports.d/office.exports', `
»/srv/office 10.0.0.0/8(rw,sync,sec=sys)
`),
      bad('infra/filestore.tf', `
resource "google_filestore_instance" "shop" {
  file_shares {
    name = "shop"
    nfs_export_options {
»      ip_ranges   = ["0.0.0.0/0"]
      access_mode = "READ_WRITE"
    }
  }
}
`),
    ],
    good: [
      good('docker/share.yml', `
services:
  nfs:
    image: registry.example.com/nfs-server:12
    environment:
      - SHARED_DIRECTORY=/data
      - PERMITTED=192.0.2.10
      - READ_ONLY=true
`),
      good('roles/storage/tasks/main.yml', `
- name: shared folder
  community.general.zfs:
    name: tank/team
    state: present
    extra_zfs_properties:
      compression: lz4
      sharenfs: "off"
`),
      good('infra/efs.tf', `
resource "aws_security_group_rule" "folder" {
  type        = "ingress"
  from_port   = 2049
  to_port     = 2049
  protocol    = "tcp"
  cidr_blocks = ["10.20.0.0/16"]
}
`),
      good('scripts/firewall.sh', `
#!/bin/sh
ufw allow ssh
ufw allow from 192.0.2.0/24 to any port 2049
ufw enable
`),
      good('scripts/storage.sh', `
#!/bin/sh
zfs create tank/data
zfs set sharenfs="rw=@192.0.2.0/24,sec=krb5p" tank/data
`),
      good('etc/exports', `
/srv/shop web1.example.com(rw,sync,root_squash,sec=krb5p)
/srv/docs *(ro,all_squash)
/srv/media 192.0.2.10(rw,sync) 192.0.2.11(rw,sync)
`),
      good('scripts/setup-nfs.sh', `
#!/bin/bash
echo "/srv/media 192.0.2.10(rw,sync,root_squash)" | sudo tee -a /etc/exports
mount -t nfs4 -o sec=krb5p files.example.com:/srv/media /mnt
`),
      good('infra/filestore.tf', `
resource "google_filestore_instance" "shop" {
  file_shares {
    name = "shop"
    nfs_export_options {
      ip_ranges   = ["10.20.0.0/28"]
      squash_mode = "ROOT_SQUASH"
    }
  }
}
`),
    ],
  },
};
