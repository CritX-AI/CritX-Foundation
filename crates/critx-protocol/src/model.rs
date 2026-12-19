//! Typed lifecycle documents. Implements: FND-05.
use critx_wire::{Bytes, Key, RecordRef, Sha256Hex};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::Value;
use std::{collections::BTreeMap, num::NonZeroU64};

// Serde's derived struct also accepts positional arrays. Require a JSON object and
// distinguish an omitted optional field from a present field of the wrong type (null).
macro_rules! object {
    ($name:ident { $($k:ident: $t:ty),* $(,)? } { $($o:ident: $u:ty),* $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Serialize)]
        pub struct $name {
            $(pub $k: $t,)*
            $(#[serde(skip_serializing_if="Option::is_none")] pub $o: Option<$u>,)*
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self,D::Error> {
                struct Object;
                impl<'de> de::Visitor<'de> for Object {
                    type Value = $name;
                    fn expecting(&self,f: &mut std::fmt::Formatter<'_>)->std::fmt::Result { f.write_str("an object") }
                    fn visit_map<A: de::MapAccess<'de>>(self, map:A)->Result<$name,A::Error>{
                        #[derive(Deserialize)] #[serde(deny_unknown_fields)]
                        struct Fields {
                            $($k: $t,)*
                            $(#[serde(default,deserialize_with="present")] $o: Option<$u>,)*
                        }
                        let Fields { $($k,)* $($o,)* } = Fields::deserialize(de::value::MapAccessDeserializer::new(map))?;
                        Ok($name { $($k,)* $($o,)* })
                    }
                }
                d.deserialize_map(Object)
            }
        }
        #[cfg(test)]
        impl shape::Shape for $name {
            fn shape() -> Value {
                shape::object(&[$((stringify!($k), <$t as shape::Shape>::shape())),*], &[$((stringify!($o), <$u as shape::Shape>::shape())),*])
            }
        }
    };
}
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
macro_rules! vocab {
    ($name:ident { $($v:ident = $s:literal),+ }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
        pub enum $name { $(#[serde(rename=$s)] $v),+ }
        #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
        impl $name { pub fn as_str(self) -> &'static str {match self {$(Self::$v => $s),+}} }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d:D)->Result<Self,D::Error> {
                let s=String::deserialize(d)?;
                match s.as_str() { $($s=>Ok(Self::$v),)+ _=>Err(de::Error::unknown_variant(&s,&[$($s),+])) }
            }
        }
        #[cfg(test)] impl shape::Shape for $name { fn shape()->Value { serde_json::json!({"enum":[$($s),+]}) } }
    };
}
vocab!(RiskClass { Routine="routine", Consequential="consequential", Severe="severe" });
vocab!(Rigor { Exploratory="exploratory", ScopeLimited="scope_limited", Prototype="prototype", Engineered="engineered", ReleaseGrade="release_grade", Critical="critical" });
vocab!(ReleaseType { Development="development", Candidate="candidate", Release="release" });
vocab!(Strength { V1="V1", V2="V2", V3="V3", V4="V4", V5="V5" });
vocab!(Step { Requirements="requirements", Plan="plan", Critic="critic", Run="run", Review="review", Decide="decide", Authorize="authorize" });
vocab!(Rule { RiskClass="risk_class", DeliveredReviewFamily="delivered_review_family" });
vocab!(Basis { Evidence="evidence", Owner="owner" });
vocab!(Role { Build="build", Verify="verify", Delegate="delegate" });
vocab!(Outcome { Completed="completed", Failed="failed", Blocked="blocked", Cancelled="cancelled", Uncertain="uncertain" });
vocab!(Verdict { Approve="approve", Revise="revise", Escalate="escalate" });
vocab!(Status { AcceptedOnEvidence="accepted_on_evidence", Unmet="unmet", Pending="pending", AcceptedByOwner="accepted_by_owner", RejectedByOwner="rejected_by_owner" });
vocab!(State { Fulfilled="fulfilled", Unfulfilled="unfulfilled", Blocked="blocked", AwaitingAcceptance="awaiting_acceptance", Rejected="rejected" });
vocab!(Permission { Allow="allow", Deny="deny" });

object!(Defaults {} {risk_class:RiskClass, rigor:Rigor, release_type:ReleaseType});
object!(Tailoring {rule:Rule, scope:Vec<Key>, reason:String, owner_ref:RecordRef, revisit:String} {});
object!(Deferral {activity:String, scope:Vec<Key>, reason:String, owner_ref:RecordRef, target_release:String, trigger:String} {});
object!(Profile {name:String,version:String} {extends:RecordRef, defaults:Defaults, steps:BTreeMap<Step,bool>, path_floors:BTreeMap<String,RiskClass>, checks:Vec<String>, tailorings:Vec<Tailoring>, deferrals:Vec<Deferral>});
object!(Context {profile:RecordRef, guidelines:Bytes, rules:Vec<Bytes>, catalog:Vec<Bytes>, risk_class:RiskClass, rigor:Rigor, release_type:ReleaseType, triggers:Vec<String>} {});
object!(Scope {subjects:Vec<Bytes>, outputs:Vec<Key>, r#in:Vec<String>, out:Vec<String>, constraints:Vec<String>, effects:Vec<String>, reversibility:String} {});
object!(Element {record:RecordRef,element_id:String} {});
object!(TechnicalClaim {property:String,strength:Strength,domain:String,targets:Vec<String>} {});
macro_rules! alternatives {
    ($name:ident { $($v:ident($t:ty)),+ }) => {
        #[derive(Clone,Debug,PartialEq,Serialize,Deserialize)] #[serde(untagged)]
        pub enum $name { $($v($t)),+ }
        #[cfg(test)] impl shape::Shape for $name { fn shape()->Value { serde_json::json!({"oneOf":[$(<$t as shape::Shape>::shape()),+]}) } }
    };
}
alternatives!(Condition { Text(String), Element(Element) });
alternatives!(Claim { Text(String), Technical(TechnicalClaim), Element(Element) });
object!(Check {id:String, definition:Bytes, policy:RecordRef, predicate:String} {mapping:Bytes});
object!(Criterion {id:String, condition:Condition, basis:Basis, subject:Key, claim:Claim, checks:Vec<Check>} {goals:Vec<Element>});
object!(AgentRoute {provider:String, model:String, family:String, family_map:Bytes} {});
alternatives!(Actor { Person(String), Agent(AgentRoute) });
vocab!(RouteSubject { Plan="plan", Delivery="delivery" });
object!(Route {subject:RouteSubject, author:Actor, reviewer:Actor} {});
object!(Orchestration {output:Key,owner:String,needs:Vec<Key>,recovery:String} {});
object!(Cell {id:String,units:Vec<String>,suite:String,target:String,features:Vec<String>} {});
object!(Release {scope:String,candidate:Key,argument:Key} {train:Key});
macro_rules! stage {
    ($name:ident { $($fields:tt)* } $optional:tt) => { object!($name {work_id:String, id:String, revision:NonZeroU64, $($fields)*} $optional); };
}
stage!(Plan {
    objective:String, domain_owner:String, context:Context, scope:Scope, criteria:Vec<Criterion>
} {
    predecessor:RecordRef, basis:Vec<RecordRef>, routes:Vec<Route>, orchestration:Vec<Orchestration>,
    cells:Vec<Cell>, release:Release, observed_commits:BTreeMap<String,String>, tailorings:Vec<Tailoring>
});

object!(Reader {id:String,version:String,build:String} {});
pub type Roles = BTreeMap<String, Vec<Key>>;
object!(Selection {catalog_entry:Key,policy:Key,parameters:BTreeMap<String,Value>,reader:Reader,features:Vec<String>,subjects:Roles,inputs:Roles,required_outputs:Vec<String>} {mapping:Key,expected_members:Vec<Key>,scan_subjects:Vec<Key>});
object!(Tool {id:String,version:String,sha256:Sha256Hex} {});
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Termination {
    Code(i32),
    Signal(String),
    Incomplete,
}
impl<'de> Deserialize<'de> for Termination {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Finished {
            Code(i32),
            Signal(String),
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            Finished(Finished),
            Text(String),
        }
        match Input::deserialize(d)? {
            Input::Finished(Finished::Code(n)) => Ok(Self::Code(n)),
            Input::Finished(Finished::Signal(s)) => Ok(Self::Signal(s)),
            Input::Text(s) if s == "incomplete" => Ok(Self::Incomplete),
            Input::Text(_) => Err(de::Error::custom(
                "expected incomplete or a termination status",
            )),
        }
    }
}
object!(ToolReceipt {tool:Tool,argv:Vec<String>,configuration:BTreeMap<String,String>,inputs:Roles,outputs:Roles,termination:Termination,coverage:Vec<String>,omissions:Vec<String>} {});
stage!(Run {
    activity:String, role:Role, target:String, inputs:RecordRef, outputs:Vec<Bytes>, outcome:Outcome
} {
    plan:RecordRef, context:Context, requirements:Vec<RecordRef>, subjects:Vec<Bytes>,
    cell_id:String, stage_id:String, dispatch_basis:RecordRef, selection:Selection,
    tool_receipt:ToolReceipt, native:Vec<RecordRef>, observed_commits:BTreeMap<String,String>
});
object!(Finding {id:String,target:String,issue:String,action:String} {});
object!(CriticAnswer {verdict:Verdict,findings:Vec<Finding>} {});
stage!(CriticVerdict {plan:RecordRef,critic_run:RecordRef,verdict:Verdict,findings:Vec<Finding>} {});
object!(CriterionResult {status:Status,support:Vec<RecordRef>} {reason:String});
stage!(Decision {
    plan:RecordRef, snapshot:RecordRef, results:BTreeMap<String,CriterionResult>, state:State, reason:String
} {predecessor:RecordRef, owner_input:Bytes, observed_commits:BTreeMap<String,String>});
/// Strict UTC time, retaining the original spelling for byte identity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct UtcTime(String);
impl TryFrom<String> for UtcTime {
    type Error = critx_wire::WireError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        critx_wire::validate_utc_timestamp(&s, "expires")?;
        Ok(Self(s))
    }
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl UtcTime {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
object!(Effect {action:String,destination:String,audience:String} {bypass:String,expires:UtcTime});
stage!(ReleaseAuthorization {decision:RecordRef,candidate:RecordRef,argument:RecordRef,owner:String,instruction:Bytes,answer:Permission,effect:Effect} {train:RecordRef});

vocab!(EnvironmentKind { Lab="lab", Production="production" });
object!(ReleaseEnvironment {kind:EnvironmentKind,binding:Bytes} {});
object!(ReleaseSheet {number:NonZeroU64,sha256:Sha256Hex} {});
object!(ReleaseMember {step:Key,entries:Vec<Bytes>} {});
object!(CorrectionMatch {change:Key,step:Key,version:String,destination:Key,audience:Key} {});
object!(ListedCorrections {clause:Key,matches:Vec<CorrectionMatch>} {});
vocab!(NoCorrections { None="none" });
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum CorrectionTerms {
    None(NoCorrections),
    Listed(ListedCorrections),
}
impl<'de> Deserialize<'de> for CorrectionTerms {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Terms;
        impl<'de> de::Visitor<'de> for Terms {
            type Value = CorrectionTerms;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(r#""none" or a listed correction clause"#)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                NoCorrections::deserialize(de::value::StrDeserializer::new(value))
                    .map(CorrectionTerms::None)
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                ListedCorrections::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(CorrectionTerms::Listed)
            }
        }
        // Dispatch by JSON type without buffering the clause, so field errors retain their paths.
        d.deserialize_any(Terms)
    }
}
vocab!(AnswerChannel { Terminal="terminal", Conversation="conversation", LocalSession="local-session" });
stage!(ReleaseAuthorizationV2 {
    round:Key,description:RecordRef,environment:ReleaseEnvironment,sheet:ReleaseSheet,
    members:Vec<ReleaseMember>,corrections:CorrectionTerms,authority:String,
    channel:AnswerChannel,instruction:String,answered_at:UtcTime,answer:Permission,
    decision:RecordRef,candidate:RecordRef,argument:RecordRef
} {expires:UtcTime,said_at:UtcTime,session:Key,train:RecordRef});

macro_rules! records {
    ($($v:ident => $id:literal),+) => {
        #[derive(Clone, Debug, PartialEq, Serialize)] #[serde(tag="format")]
        #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
        pub enum Record { $(#[serde(rename=$id)] $v(Box<$v>)),+ }
        $(impl $v { pub const FORMAT: &'static str = $id; })+
        #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
        impl Record {
            pub fn format(&self) -> &'static str { match self { $(Self::$v(_) => $id),+ } }
            pub(crate) fn from_value(id:&str, value:Value)->crate::P<Self> {
                match id { $($id => crate::codec::typed(value).map(Self::$v)),+, _ => Err(crate::codec::unsupported()) }
            }
        }
        #[cfg(test)] fn shapes()->Vec<(&'static str,Value)> {
            vec![$(($id, <$v as shape::Shape>::shape())),+]
        }
    };
}
records!(Plan=>"critx.plan/1",Run=>"critx.run/1",Decision=>"critx.decision/1",Profile=>"critx.profile/1",CriticVerdict=>"critx.critic-verdict/1",ReleaseAuthorization=>"critx.release-authorization/1",ReleaseAuthorizationV2=>"critx.release-authorization/2");

#[cfg(test)]
mod shape;
