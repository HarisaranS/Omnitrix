import {useEffect, useLayoutEffect, useRef, useState} from "react";

export type AutomationBranch = "if" | "else" | "case1" | "case2" | "case3" | "default" | "merge" | "error";
export type ErrorBranch = Exclude<AutomationBranch,"error">;
export type AutomationNode = {
  kind: string;
  icon: string;
  label: string;
  name: string;
  detail: string;
  outcome?: string;
  retrySchedule?: string;
  reorderable?: boolean;
  errorAction?: boolean;
  errorBranch?: ErrorBranch;
  branch?: AutomationBranch;
};

export function AutomationCanvas({nodes,branching,active,select,reorder}:{
  nodes:AutomationNode[]; active:number; select:(index:number)=>void;
  branching?:boolean;
  reorder?:(from:number,to:number)=>void;
}) {
  const lanes=[...new Set(nodes.flatMap(node=>node.branch&&node.branch!=="merge"&&node.branch!=="error"?[node.branch]:[]))];
  const laneLabel={if:"If match",else:"Else",case1:"Condition 1",case2:"Condition 2",case3:"Condition 3",default:"Default"};
  const recoverySplit=nodes.findIndex(node=>node.kind==="error-condition");
  const recoveryMerge=nodes.findIndex(node=>node.kind==="error-merge");
  const recoveryLanes=[...new Set(nodes.slice(recoverySplit+1).flatMap(node=>
    node.errorBranch&&node.errorBranch!=="merge"?[node.errorBranch]:[]))];
  const laneCount=Math.max(lanes.length,recoverySplit>=0?recoveryLanes.length:0);
  const viewport=useRef<HTMLDivElement>(null);
  const canvas=useRef<HTMLOListElement>(null);
  const [zoom,setZoom]=useState(100);
  const anchor=useRef<{left:number;top:number}|null>(null);
  const pan=useRef<{id:number;x:number;y:number;left:number;top:number}|null>(null);
  const dragFrom=useRef<number|null>(null);
  const [dragOver,setDragOver]=useState<number>();

  function zoomBy(delta:number,x?:number,y?:number) {
    const element=viewport.current;
    if (!element) return;
    const next=Math.min(200,Math.max(50,zoom+delta));
    if (next===zoom) return;
    const pointX=x??element.clientWidth/2, pointY=y??element.clientHeight/2;
    const ratio=next/zoom;
    anchor.current={left:(element.scrollLeft+pointX)*ratio-pointX,top:(element.scrollTop+pointY)*ratio-pointY};
    setZoom(next);
  }

  useLayoutEffect(()=>{
    if (!anchor.current) return;
    viewport.current?.scrollTo(anchor.current);
    anchor.current=null;
  },[zoom]);

  useEffect(()=>{
    const element=viewport.current;
    if (!element) return;
    const wheel=(event:WheelEvent)=>{
      if (!(event.ctrlKey||event.metaKey) || !event.deltaY) return;
      event.preventDefault();
      const rect=element.getBoundingClientRect();
      zoomBy(event.deltaY<0?10:-10,event.clientX-rect.left,event.clientY-rect.top);
    };
    element.addEventListener("wheel",wheel,{passive:false});
    return ()=>element.removeEventListener("wheel",wheel);
  },[zoom]);

  function clearDrag() {
    dragFrom.current=null;
    setDragOver(undefined);
  }

  function fit() {
    const element=viewport.current;
    const rect=canvas.current?.getBoundingClientRect();
    if (!element || !rect?.height) return;
    const maxHeight=Number.parseFloat(getComputedStyle(element).maxHeight);
    anchor.current=null;
    setZoom(Math.max(50,Math.min(100,Math.floor(zoom*maxHeight/rect.height),Math.floor(zoom*element.clientWidth/rect.width))));
    element.scrollTo(0,0);
  }

  function renderNode(node:AutomationNode,index:number) {
    function canDrop() {
      const from=dragFrom.current;
      return reorder && node.reorderable && from!==null && from!==index && nodes[from]?.branch===node.branch &&
        nodes[from]?.errorBranch===node.errorBranch;
    }
    return <li key={index} data-kind={node.kind} data-branch={node.branch} data-error-branch={node.errorBranch} data-error-action={node.errorAction||undefined} data-drop={dragOver===index||undefined}
      onDragOver={event=>{
        if (!canDrop()) return;
        event.preventDefault();
        event.dataTransfer.dropEffect="move";
        setDragOver(index);
      }}
      onDragLeave={event=>{
        if (!(event.relatedTarget instanceof Node) || !event.currentTarget.contains(event.relatedTarget)) setDragOver(undefined);
      }}
      onDrop={event=>{
        const from=dragFrom.current;
        if (!canDrop() || from===null) return;
        event.preventDefault();
        reorder?.(from,index);
        clearDrag();
      }}>
      <button type="button" className="soar-node" aria-pressed={active===index} onClick={()=>select(index)}>
        <span className="soar-node-icon" aria-hidden="true">{node.icon}</span>
        <span className="soar-node-copy"><small>{node.label}</small><strong>{node.name}</strong>
          {node.retrySchedule && <small>{node.retrySchedule}</small>}
          {node.outcome && <span>{node.outcome}</span>}</span>
      </button>
      {reorder && node.reorderable && <span className="soar-drag-handle" draggable
        title={"Drag "+node.name+" to reorder"} aria-hidden="true"
        onDragStart={event=>{
          dragFrom.current=index;
          event.dataTransfer.effectAllowed="move";
          event.dataTransfer.setData("text/plain",node.name);
          event.dataTransfer.setDragImage(event.currentTarget.parentElement!,16,16);
        }} onDragEnd={clearDrag}>⠿</span>}
    </li>;
  }

  function renderRecovery() {
    if (recoverySplit<0) return null;
    return <li className="soar-branch-lanes soar-error-lanes" data-lanes={recoveryLanes.length}
      style={{gridTemplateColumns:`repeat(${recoveryLanes.length},minmax(0,1fr))`}} data-merge={recoveryMerge>=0||undefined}>
      {recoveryLanes.map(branch=><ol key={branch} className="soar-branch-lane" aria-label={"Error "+laneLabel[branch]+" actions"}>
        {nodes.map((node,index)=>index>recoverySplit && node.errorBranch===branch && renderNode(node,index))}
      </ol>)}
    </li>;
  }

  return <div className="soar-canvas-frame" data-branching={branching||undefined}>
    <div className="soar-canvas-tools" role="group" aria-label="Canvas controls">
      <button type="button" aria-label="Zoom out" disabled={zoom===50} onClick={()=>zoomBy(-15)}>−</button>
      <output aria-label="Canvas zoom">{zoom}%</output>
      <button type="button" aria-label="Zoom in" disabled={zoom===200} onClick={()=>zoomBy(15)}>+</button>
      <button type="button" onClick={fit}>Fit workflow</button>
    </div>
    <div ref={viewport} className="soar-viewport" role="region" aria-label="Workflow canvas" tabIndex={0}
      onPointerDown={event=>{
        if (event.button!==0 || !event.isPrimary || (event.target as HTMLElement).closest("button,[draggable=true]")) return;
        const element=event.currentTarget;
        pan.current={id:event.pointerId,x:event.clientX,y:event.clientY,left:element.scrollLeft,top:element.scrollTop};
        element.setPointerCapture(event.pointerId);
      }}
      onPointerMove={event=>{
        const gesture=pan.current;
        if (!gesture || gesture.id!==event.pointerId) return;
        event.currentTarget.scrollTo(gesture.left+gesture.x-event.clientX,gesture.top+gesture.y-event.clientY);
      }}
      onLostPointerCapture={()=>{pan.current=null;}}>
      <div className="soar-canvas-scale" style={{width:zoom+"%",minWidth:laneCount>=3?laneCount*104*zoom/100:undefined}}>
      <ol ref={canvas} className="soar-canvas" data-branching={branching||undefined} style={{zoom:zoom/100}}>
        {branching ? <>
          {nodes.map((node,index)=>!node.branch && node.kind!=="merge" && renderNode(node,index))}
          <li className="soar-branch-lanes" style={{gridTemplateColumns:`repeat(${lanes.length},minmax(0,1fr))`}}
            data-lanes={lanes.length} data-merge={nodes.some(node=>node.kind==="merge")||undefined}>
            {lanes.map(branch=><ol key={branch} className="soar-branch-lane" data-branch={branch}
              aria-label={laneLabel[branch]+" actions"}>
              {nodes.map((node,index)=>node.branch===branch && renderNode(node,index))}
            </ol>)}
          </li>
          {nodes.map((node,index)=>(node.kind==="merge" || node.branch==="merge" || node.branch==="error") &&
            (recoverySplit<0 || index<=recoverySplit) && renderNode(node,index))}
        </> : nodes.map((node,index)=>(recoverySplit<0 || index<=recoverySplit) && renderNode(node,index))}
        {renderRecovery()}
        {recoveryMerge>=0 && nodes.map((node,index)=>index>=recoveryMerge && renderNode(node,index))}
      </ol>
      </div>
    </div>
  </div>;
}
