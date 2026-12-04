<!--
Purpose: Describes the motivation and personal history behind xucRun.
Approach: Preserves the maintainer narrative separately from the task-focused user documentation.
-->
# Background and origins of xucRun

**Language:** English | [Deutsch](../de/BACKGROUND.md)

## A personal note

The starting point for xucRun was a recurring need over many years across several computers in a
private setting, some of which were also used by other people. I generally work with standard
Windows accounts but still want to start individual programs with elevated privileges or under
another account without switching to a separate session or entering the same credentials for
every launch. One central use case is opening a file manager in another account's context from my
existing session; this use case led to the configuration examples for Total Commander in the
[user guide](USAGE.md#total-commander-integration). Over the years, I combined freely available
utilities and built-in Windows commands in increasingly complex scripts. But all these solutions
involved compromises. So I decided to address the matter from the ground up and developed a
dedicated native solution in C++.

As more and more work went into xucRun, it eventually seemed a shame to keep the tool to myself. I
therefore decided to publish it as a public open-source project on GitHub. Preparing it for other
users required substantial additional work on security, usability, installation, and documentation.
I made the first version public only once I considered xucRun mature enough.
I now continue developing xucRun in this repository and use both released versions and
development builds for my daily tasks on my PC.

When preparing xucRun for other users, I wanted to make it more convenient without relying on broad,
blanket approvals. Instead, users should be able to determine the balance between convenience
and narrow scope for their specific use case and understand the
effect of their selection. This led, among other things, to the
[differentiated approval dialog with selectable duration and scope](SECURITY_MODEL.md#approval-dialog-duration-and-scope).

Because xucRun processes stored credentials and uses a privileged service, its security-relevant
characteristics and limitations are documented deliberately and in detail. This level of detail
should not be understood as a claim that xucRun is less secure than tools with less detailed
documentation. Nor does it provide any assurance that all risks have been identified or
eliminated.

AI-assisted development tools made it possible for me as a sole developer to take xucRun beyond my
own use case and develop it to the point where I could publish it for other users. All requirements
and concepts, including their detailed design, were developed, specified, and reviewed by me. This
applies to the specific functionality and how it is tailored to the intended use cases; the
software architecture, including the component structure, interfaces, and Windows system
integration; program invocations, parameters, user guidance, and dialog design; security
requirements, safeguards, and underlying trade-offs; test requirements and the execution of
automated and manual tests; and the structure and content of the documentation. Overall, AI
assistance has significantly improved xucRun and helped it reach what I consider a high standard of
usability, security, documentation, and transparency.

xucRun may not be a tool the world has been waiting for, but the combination of its features
addresses some very specific use cases.

I develop xucRun as a public open-source project without commercial intent and would be glad
if it proved as useful to other individual users as it has been to me.
Feedback and suggestions about its use are welcome.

— HT64
