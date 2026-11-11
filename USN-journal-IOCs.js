0x282cd576d80 (3249): let journalEntries = journal();

let found1ML = false;
let found5ML = false;
let found1g = false;
let found2g = false;
let found3g = false;
let found4g = false;
let found5g = false;
let found6g = false;
let foundexcuses = false;
let foundMI6 = false;

for (let i = 0; i < journalEntries.length; i++) {
    let entry = journalEntries[i];

    if (!found1ML &&
        entry.reason === "deleted" &&
        entry.timestamp > time() - 43200 &&
        entry.path.endsWith("file_transfer_trace.txt")
    ) {
        result(`qk5s48875g4icdr438iv`, severe);
        found1ML = true;
    }

    if (!found5ML &&
        (entry.reason === "deleted" ||
         entry.reason === "data_change" ||
         entry.reason === "close") &&
        entry.timestamp > time() - 7200 &&
        entry.path.endsWith("edg9F6C.tmp")
    ) {
        result(`koe6f28nf3orzjy3dv9a`, severe);
        found5ML = true;
    }

    if (!found1g &&
        (entry.reason === "deleted" ||
         entry.reason === "data_change" ||
         entry.reason === "close") &&
        entry.path.endsWith("023e3e2f-20ee-475d-9d45-5188c5de46cc.tmp.node")
    ) {
        result(`r5q5m5vy475x2tpx9vgn`, severe);
        found1g = true;
    }
    
    if (!found2g &&
        (entry.reason === "deleted" ||
         entry.reason === "data_change" ||
         entry.reason === "close") &&
        entry.path.endsWith("S340p.node")
    ) {
        result(`6ehkc4k78fe58q7c8us3`, severe);
        found2g = true;
    }
    
    if (!found3g &&
        (entry.reason === "deleted" ||
         entry.reason === "data_change" ||
         entry.reason === "close") &&
        entry.path.endsWith("1kAlMiG2Kb7.tmp")
    ) {
        result(`yz3z6qut6fnkox4d6a58`, severe);
        found3g = true;
    }
    
    if (!found4g &&
        (entry.reason === "deleted" ||
         entry.reason === "data_change" ||
         entry.reason === "close") &&
        entry.path.endsWith("edg9c68.tmp")
    ) {
        result(`4qk7dcqvkqtd7r78ig4o`, severe);
        found4g = true;
    }
    
    if (!found5g &&
        (entry.reason === "deleted" ||
         entry.reason === "data_change" ||
         entry.reason === "close") &&
        entry.path.endsWith("scope_v4.json")
    ) {
        result(`b9bva7k7v3k43ht7cqzy`, severe);
        found5g = true;
    }
    
    if (!found6g &&
        (entry.reason === "deleted" ||
         entry.reason === "data_change" ||
         entry.reason === "close") &&
        entry.path.endsWith("f624bscxb-hw1x-4b33-b374-7961740b8225.tmp")
    ) {
        result(`5hsohr4y8vcohfj73bir`, severe);
        found6g = true;
    }


    if (!foundexcuses &&
        (entry.reason === "deleted" ||
         entry.reason === "data_change" ||
         entry.reason === "close") &&
        entry.path.endsWith("63180029-de99-4f60.tmp")
    ) {
        result(`5kawwbxyruag7gju8v9a`, severe);
        foundexcuses = true;
    }

    if (!foundMI6 &&
        entry.reason === "deleted" &&
        entry.timestamp > time() - 21600 &&
        entry.path.endsWith("Report.wer")
    ) {
        result(`dsu3xmbpkdpgfku6f362`, warning);
        foundMI6 = true;
    }
}