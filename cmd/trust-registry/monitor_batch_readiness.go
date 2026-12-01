//go:build maintainer

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/M78U/trust-registry/pkg/review"
)

func runMonitorBatchReadiness(args []string, out io.Writer) error {
	f:=flag.NewFlagSet("sources monitor-batch-readiness",flag.ContinueOnError)
	pin:=f.String("snapshot-sha256","","independent snapshot pin")
	dossier:=f.String("dossier","","existing exact review dossier")
	dossierPin:=f.String("dossier-sha256","","independent canonical dossier pin (from workspace)")
	evidence:=f.String("evidence","","existing private evidence directory")
	at:=f.String("at","","explicit evaluation time RFC3339")
	archive:=f.String("archive","","private endpoint archive directory")
	var refs []review.ArchiveReference
	var bundles []review.BundleReference
	type manifestRef struct{ pin,path string }
	var manifests []manifestRef
	f.Func("archive-pin","listing-id=sha256 (repeatable)",func(s string)error{
		id,h,ok:=strings.Cut(s,"=")
		if !ok||id==""||h==""||len(refs)>=review.MaxWorkspaceArchives{return errors.New("invalid archive selection")}
		refs=append(refs,review.ArchiveReference{ListingID:id,SHA256:h});return nil
	})
	f.Func("bundle-pin","sha256=private-directory (repeatable)",func(s string)error{
		h,path,ok:=strings.Cut(s,"=")
		if !ok||h==""||path==""||len(bundles)>=review.MaxWorkspaceBundles{return errors.New("invalid bundle selection")}
		bundles=append(bundles,review.BundleReference{SHA256:h,Directory:path});return nil
	})
	f.Func("purpose-pin","sha256=private-manifest-file (repeatable)",func(s string)error{
		h,path,ok:=strings.Cut(s,"=")
		if !ok||h==""||path==""||len(manifests)>=review.MaxBatchPurposeManifests{return errors.New("invalid purpose selection")}
		manifests=append(manifests,manifestRef{h,path});return nil
	})
	summary:=f.String("summary","","optional private SigLens unified summary")
	summaryPin:=f.String("summary-sha256","","independent sample summary pin")
	document:=f.String("document","","optional original private document")
	documentPin:=f.String("document-sha256","","independent sample document pin")
	sampleManifest:=f.String("sample-manifest-sha256","","select one supplied purpose manifest pin for sample")
	role:=f.String("role","","sample SIGNER or MAKER")
	docIndex:=f.Int("document-index",1,"sample document position")
	entryIndex:=f.Int("entry-index",0,"sample entry position")
	if err:=f.Parse(args);err!=nil{return err}
	if f.NArg()!=1||*pin==""||*dossier==""||*dossierPin==""||*evidence==""||*at==""{return errors.New("snapshot, snapshot pin, dossier, canonical dossier pin, evidence directory and time required")}
	when,err:=time.Parse(time.RFC3339Nano,*at);if err!=nil{return err}
	raw,err:=readSnapshot(f.Arg(0));if err!=nil{return err}
	db,err:=readSmall(*dossier,review.MaxDossierBytes);if err!=nil{return err}
	d,err:=review.DecodeDossier(db);if err!=nil{return err}
	o:=review.BatchReadinessOptions{Workspace:review.WorkspaceOptions{SnapshotSHA256:*pin,EvidenceDir:*evidence,At:when.UTC(),ArchiveDir:*archive,Archives:refs,Bundles:bundles},DossierSHA256:*dossierPin}
	for _,m:=range manifests{
		b,err:=readSmall(m.path,review.MaxPurposeManifestBytes);if err!=nil{return err}
		o.PurposeManifests=append(o.PurposeManifests,review.PinnedPurposeManifest{Bytes:b,SHA256:m.pin})
	}
	if *summary!=""||*summaryPin!=""||*document!=""||*documentPin!=""||*sampleManifest!=""||*role!=""||*entryIndex!=0||*docIndex!=1{
		if *summary==""||*summaryPin==""||*document==""||*documentPin==""||*sampleManifest==""||(*role!="SIGNER"&&*role!="MAKER")||*entryIndex<1||*docIndex<1{return errors.New("complete explicit sample selection required")}
		s,err:=readSmall(*summary,review.MaxSampleSummaryBytes);if err!=nil{return err}
		b,err:=readSmall(*document,review.MaxSampleDocumentBytes);if err!=nil{return err}
		o.Sample=&review.BatchSealSample{Summary:s,Document:b,SummarySHA256:*summaryPin,DocumentSHA256:*documentPin,ManifestSHA256:*sampleManifest,Role:*role,DocumentIndex:*docIndex,EntryIndex:*entryIndex}
	}
	report,err:=review.BatchReadiness(raw,d,o);if err!=nil{return err}
	return json.NewEncoder(out).Encode(report)
}
