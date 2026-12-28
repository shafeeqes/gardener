// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package secretbinding

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	controllermanagerconfigv1alpha1 "github.com/gardener/gardener/pkg/apis/config/controllermanager/v1alpha1"
	gardencorev1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	v1beta1constants "github.com/gardener/gardener/pkg/apis/core/v1beta1/constants"
	"github.com/gardener/gardener/pkg/controllerutils"
)

const finalizerName = "gardener.cloud/secretbinding"

// Reconciler reconciles SecretBindings.
// Shoots can no longer reference SecretBindings, hence the reconciler only removes the finalizers and labels which were
// previously added to SecretBindings and the referenced Secrets and Quotas.
// TODO(shafeeqes): Remove this controller in Gardener v1.158.
type Reconciler struct {
	Client   client.Client
	Config   controllermanagerconfigv1alpha1.SecretBindingControllerConfiguration
	Recorder events.EventRecorder
}

// Reconcile reconciles SecretBindings.
func (r *Reconciler) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	log := logf.FromContext(ctx)

	secretBinding := &gardencorev1beta1.SecretBinding{}
	if err := r.Client.Get(ctx, request.NamespacedName, secretBinding); err != nil {
		if apierrors.IsNotFound(err) {
			log.V(1).Info("Object is gone, stop reconciling")
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("error retrieving object from store: %w", err)
	}

	secret := &corev1.Secret{}
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: secretBinding.SecretRef.Namespace, Name: secretBinding.SecretRef.Name}, secret); err != nil {
		if !apierrors.IsNotFound(err) {
			return reconcile.Result{}, fmt.Errorf("failed to get Secret referenced in SecretBinding: %w", err)
		}
	} else if err := r.cleanup(ctx, secret, finalizerName, gardencorev1beta1.ExternalGardenerName); err != nil {
		return reconcile.Result{}, fmt.Errorf("failed to clean up Secret referenced in SecretBinding: %w", err)
	}

	for _, objRef := range secretBinding.Quotas {
		quota := &gardencorev1beta1.Quota{}
		if err := r.Client.Get(ctx, client.ObjectKey{Namespace: objRef.Namespace, Name: objRef.Name}, quota); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return reconcile.Result{}, fmt.Errorf("failed to get Quota %s referenced in SecretBinding: %w", client.ObjectKey{Namespace: objRef.Namespace, Name: objRef.Name}, err)
		}
		if err := r.cleanup(ctx, quota); err != nil {
			return reconcile.Result{}, fmt.Errorf("failed to clean up Quota %s referenced in SecretBinding: %w", client.ObjectKeyFromObject(quota), err)
		}
	}

	if controllerutil.ContainsFinalizer(secretBinding, gardencorev1beta1.GardenerName) {
		log.Info("Removing finalizer")
		if err := controllerutils.RemoveFinalizers(ctx, r.Client, secretBinding, gardencorev1beta1.GardenerName); err != nil {
			return reconcile.Result{}, fmt.Errorf("failed to remove finalizer: %w", err)
		}
	}

	return reconcile.Result{}, nil
}

// cleanup removes the 'referred by a secret binding' label and the given finalizers from the object.
func (r *Reconciler) cleanup(ctx context.Context, obj client.Object, finalizers ...string) error {
	if _, ok := obj.GetLabels()[v1beta1constants.LabelSecretBindingReference]; ok {
		patch := client.MergeFrom(obj.DeepCopyObject().(client.Object))
		labels := obj.GetLabels()
		delete(labels, v1beta1constants.LabelSecretBindingReference)
		obj.SetLabels(labels)
		if err := r.Client.Patch(ctx, obj, patch); err != nil {
			return fmt.Errorf("failed to remove label %s: %w", v1beta1constants.LabelSecretBindingReference, err)
		}
	}

	for _, finalizer := range finalizers {
		if controllerutil.ContainsFinalizer(obj, finalizer) {
			logf.FromContext(ctx).Info("Removing finalizer", "finalizer", finalizer, "object", client.ObjectKeyFromObject(obj)) //nolint:logcheck
			if err := controllerutils.RemoveFinalizers(ctx, r.Client, obj, finalizer); err != nil {
				return fmt.Errorf("failed to remove finalizer %s: %w", finalizer, err)
			}
		}
	}

	return nil
}
