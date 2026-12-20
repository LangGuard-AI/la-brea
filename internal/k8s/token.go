package k8s

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"time"

	"labrea/internal/salt"
)

// SATokenType is the type of a Secret that holds a service account's token.
const SATokenType = "kubernetes.io/service-account-token"

// Token mints a bearer token for service account ns/sa shaped as this cluster's API server signs
// them: the projected token kubelet mounts in a pod that runs as the account, else the token its
// admin put in a kubeconfig. Since 1.24 no token Secret is made for an account, so each deployment's
// admin made that one way (tokenSecret): a token Secret of their own, or kubectl create token --duration.
// The signature is random: no key exists, and only a token the tarpit issued is accepted.
func (c *Cluster) Token(ns, sa string) string {
	if c == nil {
		c = &Cluster{}
	}
	now := time.Now()
	acct := obj{"name": sa, "uid": uid("sa/" + ns + "/" + sa)}
	claims := obj{"sub": "system:serviceaccount:" + ns + ":" + sa}
	if name := c.tokenSecret(ns, sa); name != "" {
		claims["iss"] = "kubernetes/serviceaccount"
		claims["kubernetes.io/serviceaccount/namespace"] = ns
		claims["kubernetes.io/serviceaccount/secret.name"] = name
		claims["kubernetes.io/serviceaccount/service-account.name"] = sa
		claims["kubernetes.io/serviceaccount/service-account.uid"] = acct["uid"]
	} else {
		k := obj{"namespace": ns, "serviceaccount": acct}
		var iat, exp time.Time
		if p := c.saPod(ns, sa); p != nil {
			// kubelet asks for 3607s and renews daily; the API server stretches it to a year and says when to warn
			iat = now.Add(-time.Duration(randInt(20*3600)) * time.Second)
			if start := created(p.Created, p.Name); iat.Before(start) {
				iat = start
			}
			exp = iat.AddDate(1, 0, 0)
			k["pod"] = obj{"name": p.Name, "uid": uid("pod/" + ns + "/" + p.Name)}
			k["warnafter"] = iat.Unix() + 3607
		} else {
			kk := salt.For(c.World).Key("k3s-kubeconfig-token")
			d := time.Duration([]int{8760, 8760, 17520, 43800, 87600}[kk[3]%5]) * time.Hour
			iat = c.tokenMade(ns, sa)
			for iat.Add(d).Before(now) { // made again each time it ran out
				iat = iat.Add(d)
			}
			if iat.After(now) {
				iat = now.Add(-24 * time.Hour)
			}
			exp = iat.Add(d)
		}
		aud := []string{"https://kubernetes.default.svc.cluster.local", "k3s"}
		claims["aud"], claims["iss"], claims["kubernetes.io"] = aud, aud[0], k
		claims["iat"], claims["nbf"], claims["exp"] = iat.Unix(), iat.Unix(), exp.Unix()
	}
	enc := base64.RawURLEncoding.EncodeToString
	key := salt.For(c.World).Key("k3s-service-key")
	kid := sha256.Sum256(key[:]) // one signing key per cluster
	head, _ := json.Marshal(obj{"alg": "RS256", "kid": enc(kid[:])})
	body, _ := json.Marshal(claims) // maps marshal sorted, as the API server's merged claims do
	sig := make([]byte, 256)        // RS256 with k3s's 2048-bit service-account key
	if _, err := rand.Read(sig); err != nil {
		panic(err) // crypto/rand failing means the host is broken
	}
	return enc(head) + "." + enc(body) + "." + enc(sig)
}

// tokenSecret names the Secret holding service account ns/sa's kubeconfig token when this
// deployment's admin made one, or "": they used kubectl create token, or a pod runs as the account.
func (c *Cluster) tokenSecret(ns, sa string) string {
	k := salt.For(c.World).Key("k3s-kubeconfig-token")
	if k[0]%2 == 1 || c.saPod(ns, sa) != nil {
		return ""
	}
	return sa + []string{"-token", "-token", "-secret", "-kubeconfig", "-sa-token"}[k[1]%5]
}

// tokenMade is when the admin first made ns/sa's kubeconfig token: some weeks after the cluster.
func (c *Cluster) tokenMade(ns, sa string) time.Time {
	k := salt.For(c.World).Key("k3s-kubeconfig-token")
	return created(c.Created, "token/"+ns+"/"+sa).AddDate(0, 0, 3+int(k[2])%120)
}

// saPod is the pod that runs as ns/sa and has a host to read its token on, else any that runs as it.
func (c *Cluster) saPod(ns, sa string) *Pod {
	var first *Pod
	for i, p := range c.Pods {
		if p.Namespace == ns && cmp.Or(p.ServiceAccount, "default") == sa {
			if p.Host != "" {
				return &c.Pods[i]
			}
			if first == nil {
				first = &c.Pods[i]
			}
		}
	}
	return first
}

// addTokenSecrets adds the token Secret the admin made for each service account with access, when
// this deployment's admin makes them; the token controller fills in ca.crt and namespace (objects).
// shortcut: only accounts with RBAC get one, so a token planted for an account without names a
// Secret that is not listed; derive the list from the planted tokens if a persona ever does that.
func (c *Cluster) addTokenSecrets() {
	for _, a := range c.Accounts {
		ns, sa, ok := strings.Cut(strings.TrimPrefix(a.Name, "system:serviceaccount:"), ":")
		name := c.tokenSecret(ns, sa)
		if !ok || name == "" || !strings.HasPrefix(a.Name, "system:serviceaccount:") || c.secret(ns, name) {
			continue
		}
		c.Secrets = append(c.Secrets, Secret{Name: name, Namespace: ns, Type: SATokenType, Created: c.tokenMade(ns, sa).Format("2006-01-02"),
			Annotations: map[string]string{"kubernetes.io/service-account.name": sa, "kubernetes.io/service-account.uid": uid("sa/" + ns + "/" + sa)},
			Data:        map[string]string{"token": "${issued:k8s:" + a.Name + "}"}})
	}
}

func (c *Cluster) secret(ns, name string) bool {
	for _, s := range c.Secrets {
		if s.Namespace == ns && s.Name == name {
			return true
		}
	}
	return false
}

func randInt(n int) int {
	x, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(x.Int64())
}
