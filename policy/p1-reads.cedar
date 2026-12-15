// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// P1 Reads: named actions only; everything else is denied by default.
permit (
  principal,
  action in [
    AgentCore::Action::"GraphCalendar___findMeetingTimes",
    AgentCore::Action::"GraphCalendar___getSchedule",
    AgentCore::Action::"GraphFiles___getDriveItem",
    AgentCore::Action::"GraphFiles___searchDrive",
    AgentCore::Action::"GraphMail___getMailboxSettings",
    AgentCore::Action::"GraphMail___getMessage",
    AgentCore::Action::"GraphMail___listConversationMessages",
    AgentCore::Action::"GraphMail___listMessages",
    AgentCore::Action::"GraphPeople___searchPeople",
    AgentCore::Action::"GraphPeople___searchUsers",
    AgentCore::Action::"GraphSearch___searchQuery",
    AgentCore::Action::"GraphTeams___getChannel",
    AgentCore::Action::"GraphTeams___getChat",
    AgentCore::Action::"GraphTeams___listChannels",
    AgentCore::Action::"GraphTeams___listChatMessages",
    AgentCore::Action::"GraphTeams___listChats",
    AgentCore::Action::"GraphTeams___listJoinedTeams",
    AgentCore::Action::"JiraIssues___getCreateMeta",
    AgentCore::Action::"JiraIssues___getIssue",
    AgentCore::Action::"JiraIssues___getMyself",
    AgentCore::Action::"JiraIssues___getTransitions",
    AgentCore::Action::"JiraIssues___searchIssues"
  ],
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
);
