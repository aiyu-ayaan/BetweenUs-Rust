//! Who is in the server or group, online first.

use bu_client::proto::chat::Member;
use bu_client::proto::gateway::PresenceStatus;
use dioxus::prelude::*;
use uuid::Uuid;

use super::modals::Modal;
use super::{Avatar, Icon, Svg, display_name};
use crate::app::use_app;

#[derive(Clone, PartialEq)]
struct Person {
    id: Uuid,
    name: String,
    note: Option<String>,
    status: PresenceStatus,
    owner: bool,
}

#[component]
pub fn Members(guild: Option<Uuid>, channel: Option<Uuid>) -> Element {
    let app = use_app();
    // Reads both props, so the effect reruns when the server changes.
    use_effect(use_reactive!(|guild| {
        let mut state = app.state;
        let Some(guild) = guild else { return };
        // Subscribes: a reconnect clears the list and loads it again.
        if state.read().members.contains_key(&guild) {
            return;
        }
        let client = app.api();
        app.run(async move {
            let members: Vec<Member> = client.get(&format!("/api/guilds/{guild}/members")).await?;
            state.write().members.insert(guild, members);
            Ok(())
        });
    }));

    let people: Vec<Person> = {
        let state = app.state.read();
        let person = |id: Uuid, name: String, note: Option<String>, owner: bool| Person {
            id,
            name,
            note,
            status: state.status(id),
            owner,
        };
        let mut people: Vec<Person> = match guild {
            Some(guild) => {
                let owner = state.guild(guild).map(|g| g.guild.owner_id);
                state
                    .members
                    .get(&guild)
                    .into_iter()
                    .flatten()
                    .map(|m| {
                        let name = m.nickname.clone().unwrap_or_else(|| display_name(&m.user));
                        person(
                            m.user.id,
                            name,
                            m.user.custom_status.clone(),
                            Some(m.user.id) == owner,
                        )
                    })
                    .collect()
            }
            None => channel
                .and_then(|id| state.channel(id))
                .into_iter()
                .flat_map(|c| {
                    c.recipients.iter().map(|u| {
                        person(
                            u.id,
                            display_name(u),
                            u.custom_status.clone(),
                            Some(u.id) == c.owner_id,
                        )
                    })
                })
                .collect(),
        };
        // Your own status is the one you picked, whatever the server reports.
        let me = state.my_id();
        for p in &mut people {
            if Some(p.id) == me {
                p.status = (app.status)();
            }
        }
        people.sort_by_key(|p| p.name.to_lowercase());
        people
    };
    let (online, offline): (Vec<Person>, Vec<Person>) = people.into_iter().partition(|p| {
        !matches!(
            p.status,
            PresenceStatus::Offline | PresenceStatus::Invisible
        )
    });

    rsx! {
        aside { class: "members", "aria-label": "Members",
            MemberGroup { heading: "Online", people: online, guild }
            MemberGroup { heading: "Offline", people: offline, guild }
        }
    }
}

#[component]
fn MemberGroup(heading: &'static str, people: Vec<Person>, guild: Option<Uuid>) -> Element {
    let mut modal = use_app().modal;
    if people.is_empty() {
        return rsx! {};
    }
    rsx! {
        h2 { class: "members-heading", "{heading}, {people.len()}" }
        ul { class: if heading == "Offline" { "offline-list" },
            for p in people {
                li { key: "{p.id}",
                    button {
                        class: "member",
                        r#type: "button",
                        onclick: move |_| modal.set(Some(Modal::Profile { user: p.id, guild })),
                        Avatar { id: p.id, name: p.name.clone(), size: 32, status: Some(p.status) }
                        span { class: "member-names",
                            span { class: "member-name",
                                "{p.name}"
                                if p.owner {
                                    span { class: "owner", title: "Owner", role: "img", "aria-label": "Owner",
                                        Svg { icon: Icon::Crown, size: 14 }
                                    }
                                }
                            }
                            if let Some(note) = &p.note {
                                small { "{note}" }
                            }
                        }
                    }
                }
            }
        }
    }
}
