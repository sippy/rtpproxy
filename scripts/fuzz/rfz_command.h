#pragma once

struct rtpp_conf;
struct rtpp_command;
struct sockaddr;

int ExecuteRTPPCommand(struct rtpp_conf *, const char *, size_t, int);
int ExecuteRTPPCommandFramed(struct rtpp_conf *, struct rtpp_command *,
  struct sockaddr *);
