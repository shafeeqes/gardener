// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package secretbinding_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	gardencorev1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	"github.com/gardener/gardener/pkg/utils"
	. "github.com/gardener/gardener/pkg/utils/test/matchers"
)

var _ = Describe("SecretBinding controller test", func() {
	var (
		providerType = "provider"

		secret        *corev1.Secret
		quota         *gardencorev1beta1.Quota
		secretBinding *gardencorev1beta1.SecretBinding
	)

	BeforeEach(func() {
		name := testID + "-" + utils.ComputeSHA256Hex([]byte(testNamespace.Name + CurrentSpecReport().LeafNodeLocation.String()))[:8]

		// Simulate objects which were previously reconciled by the SecretBinding controller.
		secret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: testNamespace.Name,
				Labels: map[string]string{
					testID: testRunID,
					"provider.shoot.gardener.cloud/" + providerType: "true",
					"reference.gardener.cloud/secretbinding":        "true",
				},
				Finalizers: []string{"gardener.cloud/secretbinding"},
			},
		}

		quota = &gardencorev1beta1.Quota{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: testNamespace.Name,
				Labels: map[string]string{
					testID:                                   testRunID,
					"reference.gardener.cloud/secretbinding": "true",
				},
			},
			Spec: gardencorev1beta1.QuotaSpec{
				Scope: corev1.ObjectReference{
					APIVersion: gardencorev1beta1.SchemeGroupVersion.String(),
					Kind:       "Project",
				},
			},
		}

		secretBinding = &gardencorev1beta1.SecretBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:       name,
				Namespace:  testNamespace.Name,
				Labels:     map[string]string{testID: testRunID},
				Finalizers: []string{"gardener"},
			},
			Provider: &gardencorev1beta1.SecretBindingProvider{
				Type: providerType,
			},
			SecretRef: corev1.SecretReference{
				Name:      secret.Name,
				Namespace: secret.Namespace,
			},
			Quotas: []corev1.ObjectReference{{
				Name:      quota.Name,
				Namespace: quota.Namespace,
			}},
		}
	})

	JustBeforeEach(func() {
		By("Create Secret")
		Expect(testClient.Create(ctx, secret)).To(Succeed())
		log.Info("Created Secret for test", "secret", client.ObjectKeyFromObject(secret))

		By("Create Quota")
		Expect(testClient.Create(ctx, quota)).To(Succeed())
		log.Info("Created Quota for test", "quota", client.ObjectKeyFromObject(quota))

		By("Create SecretBinding")
		Expect(testClient.Create(ctx, secretBinding)).To(Succeed())
		log.Info("Created SecretBinding for test", "secretBinding", client.ObjectKeyFromObject(secretBinding))

		DeferCleanup(func() {
			By("Delete SecretBinding")
			Expect(testClient.Delete(ctx, secretBinding)).To(Or(Succeed(), BeNotFoundError()))
			Eventually(func() error {
				return testClient.Get(ctx, client.ObjectKeyFromObject(secretBinding), secretBinding)
			}).Should(BeNotFoundError())

			By("Delete Secret")
			Expect(testClient.Delete(ctx, secret)).To(Or(Succeed(), BeNotFoundError()))
			Eventually(func() error {
				return testClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)
			}).Should(BeNotFoundError())

			By("Delete Quota")
			Expect(testClient.Delete(ctx, quota)).To(Or(Succeed(), BeNotFoundError()))
			Eventually(func() error {
				return testClient.Get(ctx, client.ObjectKeyFromObject(quota), quota)
			}).Should(BeNotFoundError())
		})
	})

	It("should remove the finalizers and labels from SecretBinding, Secret and Quota", func() {
		By("Ensure finalizer got removed from SecretBinding")
		Eventually(func(g Gomega) {
			g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(secretBinding), secretBinding)).To(Succeed())
			g.Expect(secretBinding.Finalizers).To(BeEmpty())
		}).Should(Succeed())

		By("Ensure finalizer and label got removed from Secret")
		Eventually(func(g Gomega) {
			g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)).To(Succeed())
			g.Expect(secret.Finalizers).To(BeEmpty())
			g.Expect(secret.Labels).NotTo(HaveKey("reference.gardener.cloud/secretbinding"))
			g.Expect(secret.Labels).To(HaveKeyWithValue("provider.shoot.gardener.cloud/"+providerType, "true"))
		}).Should(Succeed())

		By("Ensure label got removed from Quota")
		Eventually(func(g Gomega) {
			g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(quota), quota)).To(Succeed())
			g.Expect(quota.Labels).NotTo(HaveKey("reference.gardener.cloud/secretbinding"))
		}).Should(Succeed())
	})
})
