// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package secretbinding

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	gardencorev1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	"github.com/gardener/gardener/pkg/client/kubernetes"
	. "github.com/gardener/gardener/pkg/utils/test/matchers"
)

var _ = Describe("Reconciler", func() {
	var (
		ctx        = context.TODO()
		fakeClient client.Client
		reconciler *Reconciler

		secretBinding *gardencorev1beta1.SecretBinding
		secret        *corev1.Secret
		quota         *gardencorev1beta1.Quota
		request       reconcile.Request
	)

	BeforeEach(func() {
		fakeClient = fakeclient.NewClientBuilder().WithScheme(kubernetes.GardenScheme).Build()
		reconciler = &Reconciler{Client: fakeClient}

		secret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "secret",
				Namespace: "garden-foo",
				Labels: map[string]string{
					"provider.shoot.gardener.cloud/local":         "true",
					"reference.gardener.cloud/secretbinding":      "true",
					"reference.gardener.cloud/credentialsbinding": "true",
				},
				Finalizers: []string{"gardener.cloud/secretbinding", "gardener.cloud/gardener", "gardener.cloud/credentialsbinding"},
			},
		}
		quota = &gardencorev1beta1.Quota{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "quota",
				Namespace: "garden-foo",
				Labels: map[string]string{
					"reference.gardener.cloud/secretbinding":      "true",
					"reference.gardener.cloud/credentialsbinding": "true",
				},
			},
		}
		secretBinding = &gardencorev1beta1.SecretBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "secretbinding",
				Namespace:  "garden-foo",
				Finalizers: []string{"gardener"},
			},
			SecretRef: corev1.SecretReference{Name: secret.Name, Namespace: secret.Namespace},
			Quotas:    []corev1.ObjectReference{{Name: quota.Name, Namespace: quota.Namespace}},
		}
		request = reconcile.Request{NamespacedName: client.ObjectKeyFromObject(secretBinding)}
	})

	It("should remove the finalizers and labels added by the controller", func() {
		Expect(fakeClient.Create(ctx, secret)).To(Succeed())
		Expect(fakeClient.Create(ctx, quota)).To(Succeed())
		Expect(fakeClient.Create(ctx, secretBinding)).To(Succeed())

		Expect(reconciler.Reconcile(ctx, request)).To(Equal(reconcile.Result{}))

		Expect(fakeClient.Get(ctx, client.ObjectKeyFromObject(secretBinding), secretBinding)).To(Succeed())
		Expect(secretBinding.Finalizers).To(BeEmpty())

		Expect(fakeClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)).To(Succeed())
		Expect(secret.Finalizers).To(ConsistOf("gardener.cloud/credentialsbinding"))
		Expect(secret.Labels).To(Equal(map[string]string{
			"provider.shoot.gardener.cloud/local":         "true",
			"reference.gardener.cloud/credentialsbinding": "true",
		}))

		Expect(fakeClient.Get(ctx, client.ObjectKeyFromObject(quota), quota)).To(Succeed())
		Expect(quota.Labels).To(Equal(map[string]string{"reference.gardener.cloud/credentialsbinding": "true"}))
	})

	It("should remove the finalizer from the SecretBinding if referenced Secret and Quota do not exist", func() {
		Expect(fakeClient.Create(ctx, secretBinding)).To(Succeed())

		Expect(reconciler.Reconcile(ctx, request)).To(Equal(reconcile.Result{}))

		Expect(fakeClient.Get(ctx, client.ObjectKeyFromObject(secretBinding), secretBinding)).To(Succeed())
		Expect(secretBinding.Finalizers).To(BeEmpty())
	})

	It("should release a SecretBinding which is being deleted", func() {
		Expect(fakeClient.Create(ctx, secret)).To(Succeed())
		Expect(fakeClient.Create(ctx, secretBinding)).To(Succeed())
		Expect(fakeClient.Delete(ctx, secretBinding)).To(Succeed())

		Expect(reconciler.Reconcile(ctx, request)).To(Equal(reconcile.Result{}))

		Expect(fakeClient.Get(ctx, client.ObjectKeyFromObject(secretBinding), secretBinding)).To(BeNotFoundError())
	})

	It("should do nothing if the SecretBinding does not exist", func() {
		Expect(reconciler.Reconcile(ctx, request)).To(Equal(reconcile.Result{}))
	})
})
