package registry

import (
 "context"
 "fmt"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestDiscoveryDownloadTransport(t *testing.T){
 for _,tc:=range []struct{name string;status int;media,encoding,body string;ok bool}{
  {"json",200,"application/json; charset=utf-8","","{}",true},
  {"missing",404,"application/json","","{}",false},
  {"redirect",302,"application/json","","{}",false},
  {"html",200,"text/html","","<html>",false},
  {"encoded",200,"application/json","gzip","abc",false},
  {"empty",200,"application/json","","",false},
 }{
  t.Run(tc.name,func(t *testing.T){
   s:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    if r.Method!="GET"||r.Header.Get("Accept-Encoding")!="identity"||r.Header.Get("Authorization")!=""||r.Header.Get("Cookie")!=""{t.Error("unexpected request")}
    w.Header().Set("Content-Type",tc.media)
    if tc.encoding!=""{w.Header().Set("Content-Encoding",tc.encoding)}
    w.WriteHeader(tc.status);fmt.Fprint(w,tc.body)
   }));defer s.Close()
   c:=s.Client();c.Timeout=time.Second;c.CheckRedirect=func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}
   raw,err:=downloadDiscoveryDataset(context.Background(),c,s.URL)
   if (err==nil)!=tc.ok||(tc.ok&&string(raw)!=tc.body){t.Fatalf("raw=%q err=%v",raw,err)}
  })
 }
}
func TestDiscoveryDownloadBounds(t *testing.T){
 s:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Content-Type","application/json")
  if r.URL.Path=="/declared"{w.Header().Set("Content-Length",fmt.Sprint(MaxStaticDiscoveryDatasetBytes+1));return}
  w.(http.Flusher).Flush()
  chunk:=strings.Repeat("x",1<<20)
  for i:=0;i<26;i++{if _,err:=fmt.Fprint(w,chunk);err!=nil{return}}
 }));defer s.Close()
 c:=s.Client();c.Timeout=5*time.Second
 for _,path:=range []string{"/declared","/stream"}{
  if _,err:=downloadDiscoveryDataset(context.Background(),c,s.URL+path);err==nil{t.Fatal("oversized accepted",path)}
 }
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if _,err:=downloadDiscoveryDataset(ctx,c,s.URL);err==nil{t.Fatal("cancelled request accepted")}
}
