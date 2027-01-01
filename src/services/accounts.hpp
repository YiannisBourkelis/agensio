// The account database, read with the reentrant calls (getpwnam_r, getpwuid_r, getgrnam_r,
// getgrgid_r): each answer is the caller's own copy. The plain calls return one static record per
// database, shared by every thread of the process and by the next call of the same kind on the same
// thread: worker 0's role decision for a control connection read an account another thread's lookup
// was overwriting, and the pool writer's group for the state directories was the server's, looked up
// after it into the same record (the memory-safety review of 2026-11-19, M17). Off the request path:
// the control socket's accept, configuration checks, the pools, tasks and installs. POSIX; on Windows
// every lookup finds nothing.
#pragma once

#include <optional>
#include <string>
#include <vector>

namespace agensio::accounts {

struct User {
    std::string name;
    unsigned uid = 0;
    unsigned gid = 0;  // the primary group
    std::string home, shell;
};

struct Group {
    std::string name;
    unsigned gid = 0;
    std::vector<std::string> members;  // those the group's own record lists, not the accounts whose primary group it is
};

std::optional<User> user_named(const std::string& name);
std::optional<User> user_with_uid(unsigned uid);
std::optional<Group> group_named(const std::string& name);
std::optional<Group> group_with_gid(unsigned gid);

// The groups of the account `name` whose primary group is `gid`, that one included (getgrouplist,
// which is thread-safe); empty when it cannot be read.
std::vector<unsigned> groups_of(const std::string& name, unsigned gid);

// While it stands, root's process is the account `name` with its groups for whatever is opened, and root again afterwards.
// Every thread of the process changes, so it is for a start and a command, before there is anything else to do.
class Acting {
public:
    Acting(const std::string& name, unsigned gid);
    ~Acting() { back(); }
    Acting(const Acting&) = delete;
    Acting& operator=(const Acting&) = delete;
    explicit operator bool() const noexcept { return on_; }

private:
    void back();
    std::vector<unsigned> groups_;
    unsigned gid_ = 0;
    bool on_ = false;
};

}  // namespace agensio::accounts
